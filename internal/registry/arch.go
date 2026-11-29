package registry

import goruntime "runtime"

// archLabel is runtime.ArchLabel: the image label naming a native x86_64 image.
const archLabel = "sh.kido.arch"

// OCIArch is the OCI platform architecture of an image with these config labels: amd64 for a
// native x86_64 image, arm64 for every other kido image.
func OCIArch(labels map[string]string) string {
	if labels[archLabel] == "x86_64" {
		return "amd64"
	}
	return "arm64"
}

// KnownOCIArch reports whether a darwin image of this architecture is a kido image.
func KnownOCIArch(arch string) bool { return arch == "arm64" || arch == "amd64" }

// HostOCIArch is the architecture a pull prefers when an index offers both: the host's own, which
// runs natively (KVM on Linux), where the other is emulated or not runnable at all.
func HostOCIArch() string {
	if goruntime.GOARCH == "amd64" {
		return "amd64"
	}
	return "arm64"
}
