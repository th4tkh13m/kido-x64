package runtime

// ArchLabel is the image label that names the guest's architecture. kido's darwin images are arm64
// and carry none; the native x86_64 image (KidoDarwin built for x86_64) has "x86_64".
const ArchLabel = "sh.kido.arch"

const (
	archARM64  = "arm64"
	archX86_64 = "x86_64"
)

// imageArch is the guest architecture an image's labels name.
func imageArch(labels map[string]string) string {
	if labels[ArchLabel] == archX86_64 {
		return archX86_64
	}
	return archARM64
}
