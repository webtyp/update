package update

import (
	"errors"
	"strings"
)

// ImageAsset is the Release asset naming the container image a release published, pinned by digest
// ("<image>@sha256:<hex>"). It is listed in ChecksumsAsset, so the keyless signature covers it.
// Example: download(releaseURL + "/" + update.ImageAsset)
const ImageAsset = "image.txt"

// ErrImagePin: the image asset does not name the expected image pinned by a sha256 digest.
var ErrImagePin = errors.New("update: image.txt does not pin the expected image by sha256 digest")

// PinnedImage reads an ImageAsset body and returns its reference when it is image pinned by a digest
// ("ghcr.io/acme/tool@sha256:…"); a tag, another image or anything else is ErrImagePin.
// Example: ref, err := update.PinnedImage(body, "ghcr.io/acme/tool")
func PinnedImage(body []byte, image string) (string, error) {
	ref := strings.TrimSpace(string(body))
	digest, ok := strings.CutPrefix(ref, image+imageDigestMark)
	if !ok || !validDigest(digest) {
		return "", ErrImagePin
	}
	return ref, nil
}
