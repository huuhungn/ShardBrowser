//! Screenshots, PDF and the emulated viewport (plan PR-C3): patchright-core 1.61.1's
//! `screenshotter.ts` (`inPagePrepareForScreenshots` is its source text), CRPage
//! `takeScreenshot`/`pdf` and FrameSession `_updateViewport` (Apache-2.0, Copyright Microsoft
//! Corporation; see vendor/playwright/NOTICE).

use super::browser::Browser;
use super::conn::CLOSED;
use super::eval::{Target, to_json};
use super::net::b64;
use base64::Engine;
use serde_json::{Value, json};

const PREPARE: &str = r#"function inPagePrepareForScreenshots(screenshotStyle, hideCaret, disableAnimations, syncAnimations) {
  if (syncAnimations) {
    const style = document.createElement("style");
    style.textContent = "body {}";
    document.head.appendChild(style);
    document.documentElement.getBoundingClientRect();
    style.remove();
  }
  if (!screenshotStyle && !hideCaret && !disableAnimations)
    return;
  const collectRoots = (root, roots2 = []) => {
    roots2.push(root);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    do {
      const node = walker.currentNode;
      const shadowRoot = node instanceof Element ? node.shadowRoot : null;
      if (shadowRoot)
        collectRoots(shadowRoot, roots2);
    } while (walker.nextNode());
    return roots2;
  };
  const roots = collectRoots(document);
  const cleanupCallbacks = [];
  if (screenshotStyle) {
    for (const root of roots) {
      const styleTag = document.createElement("style");
      styleTag.textContent = screenshotStyle;
      if (root === document)
        document.documentElement.append(styleTag);
      else
        root.append(styleTag);
      cleanupCallbacks.push(() => {
        styleTag.remove();
      });
    }
  }
  if (hideCaret) {
    const elements = /* @__PURE__ */ new Map();
    for (const root of roots) {
      root.querySelectorAll("input,textarea,[contenteditable]").forEach((element2) => {
        elements.set(element2, {
          value: element2.style.getPropertyValue("caret-color"),
          priority: element2.style.getPropertyPriority("caret-color")
        });
        element2.style.setProperty("caret-color", "transparent", "important");
      });
    }
    cleanupCallbacks.push(() => {
      for (const [element2, value2] of elements)
        element2.style.setProperty("caret-color", value2.value, value2.priority);
    });
  }
  if (disableAnimations) {
    const infiniteAnimationsToResume = /* @__PURE__ */ new Set();
    const handleAnimations = (root) => {
      for (const animation of root.getAnimations()) {
        if (!animation.effect || animation.playbackRate === 0 || infiniteAnimationsToResume.has(animation))
          continue;
        const endTime = animation.effect.getComputedTiming().endTime;
        if (Number.isFinite(endTime)) {
          try {
            animation.finish();
          } catch (e) {
          }
        } else {
          try {
            animation.cancel();
            infiniteAnimationsToResume.add(animation);
          } catch (e) {
          }
        }
      }
    };
    for (const root of roots) {
      const handleRootAnimations = handleAnimations.bind(null, root);
      handleRootAnimations();
      root.addEventListener("transitionrun", handleRootAnimations);
      root.addEventListener("animationstart", handleRootAnimations);
      cleanupCallbacks.push(() => {
        root.removeEventListener("transitionrun", handleRootAnimations);
        root.removeEventListener("animationstart", handleRootAnimations);
      });
    }
    cleanupCallbacks.push(() => {
      for (const animation of infiniteAnimationsToResume) {
        try {
          animation.play();
        } catch (e) {
        }
      }
    });
  }
  window.__pwCleanupScreenshot = () => {
    for (const cleanupCallback of cleanupCallbacks)
      cleanupCallback();
    delete window.__pwCleanupScreenshot;
  };
}"#;

const FULL_PAGE_SIZE: &str = "() => {
          if (!document.body || !document.documentElement)
            return null;
          return {
            width: Math.max(
              document.body.scrollWidth,
              document.documentElement.scrollWidth,
              document.body.offsetWidth,
              document.documentElement.offsetWidth,
              document.body.clientWidth,
              document.documentElement.clientWidth
            ),
            height: Math.max(
              document.body.scrollHeight,
              document.documentElement.scrollHeight,
              document.body.offsetHeight,
              document.documentElement.offsetHeight,
              document.body.clientHeight,
              document.documentElement.clientHeight
            )
          };
        }";

/// A function of the main frame's utility world, as JSON.
async fn main_value(b: &Browser, page: &str, function: &str) -> Result<Value, String> {
    let (frame, _) = b.main_frame(page)?;
    let r = Target {
        browser: b,
        page,
        frame: &frame,
    }
    .evaluate(function, true)
    .await?;
    Ok(r.as_ref()
        .map(to_json)
        .transpose()?
        .flatten()
        .unwrap_or(Value::Null))
}

fn num(v: &Value, key: &str) -> f64 {
    v[key].as_f64().unwrap_or(0.0)
}

/// `_originalViewportSize`: the emulated viewport, else the window's inner size.
pub async fn viewport_size(b: &Browser, page: &str) -> Result<(f64, f64), String> {
    let emulated = b.with(|s| {
        s.pages
            .iter()
            .find(|p| p.target_id == page)
            .and_then(|p| p.viewport.clone())
    });
    if let Some((w, h)) = emulated {
        return Ok((w.as_f64().unwrap_or(0.0), h.as_f64().unwrap_or(0.0)));
    }
    let v = main_value(
        b,
        page,
        "() => ({ width: window.innerWidth, height: window.innerHeight })",
    )
    .await?;
    Ok((num(&v, "width"), num(&v, "height")))
}

/// Runs an expression in the utility world of every frame, errors ignored
/// (`safeNonStallingEvaluateInAllFrames`).
async fn in_all_frames(b: &Browser, page: &str, expression: &str) {
    let frames: Vec<String> = b.with(|s| {
        s.pages
            .iter()
            .find(|p| p.target_id == page)
            .map(|p| p.frame_order().iter().map(|f| f.id.clone()).collect())
            .unwrap_or_default()
    });
    let runs = frames.iter().map(|frame| async move {
        let _ = Target {
            browser: b,
            page,
            frame,
        }
        .evaluate(expression, false)
        .await;
    });
    futures_util::future::join_all(runs).await;
}

/// `_preparePageForScreenshot` with the caret hidden, then `document.fonts.ready` in `frame`.
pub async fn prepare(b: &Browser, page: &str, frame: &str) {
    in_all_frames(
        b,
        page,
        &format!("({PREPARE})(undefined, true, false, false)"),
    )
    .await;
    let _ = Target {
        browser: b,
        page,
        frame,
    }
    .evaluate("document.fonts.ready", false)
    .await;
}

/// `_restorePageAfterScreenshot`.
pub async fn restore(b: &Browser, page: &str) {
    in_all_frames(
        b,
        page,
        "window.__pwCleanupScreenshot && window.__pwCleanupScreenshot()",
    )
    .await;
}

/// `helper.enclosingIntRect`.
pub fn enclosing_int_rect([x, y, w, h]: [f64; 4]) -> [f64; 4] {
    let x1 = (x + 1e-3).floor();
    let y1 = (y + 1e-3).floor();
    let x2 = (x + w - 1e-3).ceil();
    let y2 = (y + h - 1e-3).ceil();
    [x1, y1, x2 - x1, y2 - y1]
}

/// The image format of a screenshot: PNG, or JPEG at a quality (Playwright's default is 80).
#[derive(Clone, Copy)]
pub struct Format {
    pub jpeg: bool,
    pub quality: Option<u32>,
}

impl Format {
    pub const PNG: Format = Format {
        jpeg: false,
        quality: None,
    };

    pub fn mime(self) -> &'static str {
        if self.jpeg { "image/jpeg" } else { "image/png" }
    }

    fn params(self) -> Value {
        if self.jpeg {
            json!({ "format": "jpeg", "quality": self.quality.unwrap_or(80) })
        } else {
            json!({ "format": "png" })
        }
    }
}

/// CRPage `takeScreenshot` as base64: `document` in page coordinates, or else the
/// viewport rectangle `viewport` (width, height).
pub async fn capture(
    b: &Browser,
    page: &str,
    document: Option<[f64; 4]>,
    viewport: Option<(f64, f64)>,
    fits: bool,
    format: Format,
) -> Result<String, String> {
    let session = b.with(|s| {
        s.pages
            .iter()
            .find(|p| p.target_id == page && !p.closed)
            .map(|p| p.session.clone())
    });
    let session = session.ok_or_else(|| CLOSED.to_owned())?;
    let s = Some(session.as_str());
    let metrics = b.conn.send(s, "Page.getLayoutMetrics", json!({})).await?;
    let vv = &metrics["visualViewport"];
    let scale = vv["scale"].as_f64().unwrap_or(1.0);
    let [x, y, width, height] = match (document, viewport) {
        (Some(rect), _) => rect,
        (None, Some((w, h))) => [
            num(vv, "pageX"),
            num(vv, "pageY"),
            (w / scale + 1e-3).floor(),
            (h / scale + 1e-3).floor(),
        ],
        (None, None) => [0.0; 4],
    };
    let clip = json!({
        "x": x,
        "y": y,
        "width": width,
        "height": height,
        "scale": if viewport.is_some() { scale } else { 1.0 },
    });
    let mut params = format.params();
    params["clip"] = clip;
    params["captureBeyondViewport"] = json!(!fits);
    let r = b.conn.send(s, "Page.captureScreenshot", params).await?;
    Ok(r["data"].as_str().unwrap_or_default().to_owned())
}

/// `page.screenshot({ fullPage })`; errors follow `page.screenshot: `.
pub async fn screenshot(
    b: &Browser,
    page: &str,
    full_page: bool,
    format: Format,
) -> Result<String, String> {
    let (vw, vh) = viewport_size(b, page).await?;
    let (frame, _) = b.main_frame(page)?;
    prepare(b, page, &frame).await;
    let shot = async {
        if full_page {
            let size = main_value(b, page, FULL_PAGE_SIZE).await?;
            if size.is_null() {
                return Err("TypeError: Cannot read properties of null (reading 'width')".into());
            }
            let (w, h) = (num(&size, "width"), num(&size, "height"));
            capture(
                b,
                page,
                Some([0.0, 0.0, w, h]),
                None,
                w <= vw && h <= vh,
                format,
            )
            .await
        } else {
            capture(b, page, None, Some((vw, vh)), true, format).await
        }
    }
    .await;
    restore(b, page).await;
    shot
}

/// `page.pdf({ printBackground: true })` as base64; errors follow `page.pdf: `.
pub async fn pdf(b: &Browser, page: &str) -> Result<String, String> {
    let (_, session) = b.main_frame(page)?;
    let s = Some(session.as_str());
    let r = b
        .conn
        .send(
            s,
            "Page.printToPDF",
            json!({
                "transferMode": "ReturnAsStream",
                "landscape": false,
                "displayHeaderFooter": false,
                "headerTemplate": "",
                "footerTemplate": "",
                "printBackground": true,
                "scale": 1,
                "paperWidth": 8.5,
                "paperHeight": 11,
                "marginTop": 0,
                "marginBottom": 0,
                "marginLeft": 0,
                "marginRight": 0,
                "pageRanges": "",
                "preferCSSPageSize": false,
                "generateTaggedPDF": false,
                "generateDocumentOutline": false,
            }),
        )
        .await?;
    let handle = r["stream"].clone();
    let mut bytes = Vec::new();
    loop {
        let chunk = b
            .conn
            .send(s, "IO.read", json!({ "handle": handle }))
            .await?;
        let data = chunk["data"].as_str().unwrap_or("");
        if chunk["base64Encoded"].as_bool() == Some(true) {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| e.to_string())?;
            bytes.extend(decoded);
        } else {
            bytes.extend(data.as_bytes());
        }
        if chunk["eof"].as_bool() == Some(true) {
            break;
        }
    }
    b.conn
        .send(s, "IO.close", json!({ "handle": handle }))
        .await?;
    Ok(b64(&bytes))
}

/// `page.setViewportSize({ width, height })`: the client's integer check, then
/// `Emulation.setDeviceMetricsOverride` unless it is the one already set. Errors follow
/// `page.setViewportSize: `.
pub async fn set_viewport(
    b: &Browser,
    page: &str,
    width: &Value,
    height: &Value,
) -> Result<(), String> {
    for (key, v) in [("width", width), ("height", height)] {
        let n = v.as_f64().unwrap_or(f64::NAN);
        if n.fract() != 0.0 || !n.is_finite() {
            return Err(format!(
                "viewportSize.{key}: expected integer, got float {}",
                crate::js::string(Some(v))
            ));
        }
    }
    let (_, session) = b.main_frame(page)?;
    let same = b.with(|s| {
        let p = s.pages.iter_mut().find(|p| p.target_id == page);
        p.map(|p| {
            let same = p.viewport.as_ref() == Some(&(width.clone(), height.clone()));
            p.viewport = Some((width.clone(), height.clone()));
            same
        })
    });
    if same != Some(false) {
        return Ok(());
    }
    b.conn
        .send(
            Some(&session),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "mobile": false,
                "width": width,
                "height": height,
                "screenWidth": width,
                "screenHeight": height,
                "deviceScaleFactor": 1,
                "screenOrientation": { "angle": 0, "type": "landscapePrimary" },
            }),
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enclosing_int_rect_rounds_out_like_playwright() {
        assert_eq!(
            enclosing_int_rect([10.5, 20.0004, 100.2, 40.0]),
            [10.0, 20.0, 101.0, 40.0]
        );
        assert_eq!(
            enclosing_int_rect([8.0, 8.0, 120.0, 60.0]),
            [8.0, 8.0, 120.0, 60.0]
        );
    }
}
