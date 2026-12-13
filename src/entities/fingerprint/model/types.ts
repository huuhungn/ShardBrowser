/// Library fingerprint backing the editor GPU select; payload supplies the coherent base.
export type FingerprintEntry = {
  id: string;
  label: string;
  platform: string;
  chrome: string;
  gpu: string;
  tag_color: string;
  builtin: boolean;
  payload: any;
};

/// What this machine's GPU really supports, as reported by the engine itself.
export type HostGlCaps = {
  renderer: string;
  vendor: string;
  webgl1: string[];
  webgl2: string[];
  /// `null` means never probed — not "this machine supports nothing".
  webgpu: string[] | null;
  /// GPUAdapterInfo.subgroupMinSize/MaxSize; `null` or `[0, 0]` is not known.
  subgroup_sizes?: [number, number] | null;
  engine_version: string;
};

/// What a fingerprint asks of this machine that the machine cannot give. `compatible:
/// false` is catchable: the extension is listed but getExtension() returns null.
export type GpuCompat = {
  compatible: boolean;
  missing_webgl1: string[];
  missing_webgl2: string[];
  /// WebGPU features the profile claims that this machine's adapter lacks.
  missing_webgpu: string[];
  /// The profile's subgroup size range when it leaves out this machine's real size.
  subgroup_mismatch?: [number, number] | null;
  profile_renderer: string;
};
