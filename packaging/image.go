package packaging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// ImageUID is the numeric user of the container; the image has no passwd file.
const ImageUID = 65532

// ImageSpec describes an image for one platform.
type ImageSpec struct {
	Target  Target
	Entries []Entry
}

// ImageEntries is the content of the container image: the programs, the
// documents that carry the licence status, and the directories that volumes
// are mounted over, owned by the container user so that a new volume gets the
// right owner on first use. There is no shell, no package manager and no
// distribution below it.
func (p Payload) ImageEntries(r Release) ([]Entry, error) {
	var out []Entry
	for _, c := range append(append([]struct{ Name, Package string }{}, Commands...), InitCommand) {
		b, err := p.Bin.Read(c.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, Entry{Path: "/usr/local/bin/" + c.Name, Mode: 0o755, Data: b})
	}
	out = append(out,
		Entry{Path: "/usr/local/bin", Dir: true, Mode: 0o755},
		Entry{Path: "/usr/local", Dir: true, Mode: 0o755},
		Entry{Path: "/usr", Dir: true, Mode: 0o755},
		Entry{Path: "/tmp", Dir: true, Mode: 0o1777},
		Entry{Path: "/config", Dir: true, Mode: 0o700, UID: ImageUID, GID: ImageUID},
		Entry{Path: "/backup", Dir: true, Mode: 0o700, UID: ImageUID, GID: ImageUID},
		Entry{Path: "/pgsecret", Dir: true, Mode: 0o755, UID: ImageUID, GID: ImageUID},
		Entry{Path: "/var", Dir: true, Mode: 0o755},
		Entry{Path: "/var/lib", Dir: true, Mode: 0o755},
		Entry{Path: "/var/lib/datactl", Dir: true, Mode: 0o700, UID: ImageUID, GID: ImageUID},
		Entry{Path: "/usr/share", Dir: true, Mode: 0o755},
		Entry{Path: "/usr/share/doc", Dir: true, Mode: 0o755},
		Entry{Path: "/usr/share/doc/datactl", Dir: true, Mode: 0o755},
		Entry{Path: "/usr/share/doc/datactl/sbom.cdx.json", Mode: 0o644, Data: p.SBOM},
	)
	for _, n := range []string{"legal/licensing.md", "architecture/dependencies.md", "README.md"} {
		if d, ok := p.Docs[n]; ok {
			dir := "/usr/share/doc/datactl"
			if i := bytes.LastIndexByte([]byte(n), '/'); i >= 0 {
				dir += "/" + n[:i]
				out = append(out, Entry{Path: dir, Dir: true, Mode: 0o755})
			}
			out = append(out, Entry{Path: "/usr/share/doc/datactl/" + n, Mode: 0o644, Data: d})
		}
	}
	return out, nil
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *platform         `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

type blob struct {
	digest string // sha256:...
	data   []byte
}

func newBlob(data []byte) blob { return blob{crypto.Digest(data), data} }

func (b blob) desc(mt string) descriptor {
	return descriptor{MediaType: mt, Digest: b.digest, Size: int64(len(b.data))}
}

// imageBlobs builds the config, the layer and the manifest of one platform.
func imageBlobs(r Release, spec ImageSpec) (layer, config, manifest blob, err error) {
	var tarBuf bytes.Buffer
	if err = WriteTar(&tarBuf, spec.Entries, r.Epoch, "/"); err != nil {
		return
	}
	diffID := crypto.Digest(tarBuf.Bytes())
	var gz bytes.Buffer
	zw := Gzip(&gz)
	if _, err = zw.Write(tarBuf.Bytes()); err != nil {
		return
	}
	if err = zw.Close(); err != nil {
		return
	}
	layer = newBlob(gz.Bytes())
	created := r.Epoch.UTC().Format(time.RFC3339)
	cfg := map[string]any{
		"created": created, "architecture": spec.Target.Arch, "os": spec.Target.OS,
		"config": map[string]any{
			"User": fmt.Sprintf("%d:%d", ImageUID, ImageUID), "Entrypoint": []string{"/usr/local/bin/datactl"},
			"Cmd": []string{"--help"}, "WorkingDir": "/", "Env": []string{"PATH=/usr/local/bin"},
			"ExposedPorts": map[string]any{"8470/tcp": struct{}{}, "8480/tcp": struct{}{}},
			"Labels":       ImageLabels(r),
		},
		"rootfs":  map[string]any{"type": "layers", "diff_ids": []string{diffID}},
		"history": []map[string]any{{"created": created, "created_by": "datactl-dist: release binaries only, no base image", "empty_layer": false}},
	}
	cb, err := json.Marshal(cfg)
	if err != nil {
		return
	}
	config = newBlob(cb)
	m := map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": config.desc("application/vnd.oci.image.config.v1+json"),
		"layers": []descriptor{layer.desc("application/vnd.oci.image.layer.v1.tar+gzip")},
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return
	}
	manifest = newBlob(mb)
	return
}

// ImageLabels are the OCI annotations of the image. The source and licence
// labels are left out on purpose: no repository address is published and the
// licence terms are not approved.
func ImageLabels(r Release) map[string]string {
	return map[string]string{
		"org.opencontainers.image.title":         "datactl",
		"org.opencontainers.image.description":   "Self-hosted data security platform: control plane, worker and gateway in one program.",
		"org.opencontainers.image.version":       r.Version,
		"org.opencontainers.image.revision":      r.Commit,
		"org.opencontainers.image.created":       r.Epoch.UTC().Format(time.RFC3339),
		"org.opencontainers.image.vendor":        "ctlplne studio",
		"org.opencontainers.image.base.name":     "scratch",
		"com.ctlplne.datactl.licence-status":     "terms not approved; see /usr/share/doc/datactl/legal/licensing.md in the image",
		"com.ctlplne.datactl.contains-no-shell":  "true",
		"com.ctlplne.datactl.first-start-helper": "/usr/local/bin/datactl-init",
	}
}

// WriteImageArchive writes an OCI image layout as a tar that "docker load"
// and "podman load" read. With several platforms it holds an image index. It
// also carries the older manifest.json of "docker save", for a single image.
func WriteImageArchive(w io.Writer, r Release, repoTag string, specs []ImageSpec) error {
	blobs := map[string][]byte{}
	var manifests []descriptor
	type saved struct {
		Config string
		Layers []string
	}
	var legacy []saved
	for _, s := range specs {
		layer, config, manifest, err := imageBlobs(r, s)
		if err != nil {
			return err
		}
		for _, b := range []blob{layer, config, manifest} {
			blobs[b.digest] = b.data
		}
		d := manifest.desc("application/vnd.oci.image.manifest.v1+json")
		d.Platform = &platform{Architecture: s.Target.Arch, OS: s.Target.OS}
		manifests = append(manifests, d)
		legacy = append(legacy, saved{"blobs/sha256/" + config.digest[7:], []string{"blobs/sha256/" + layer.digest[7:]}})
	}
	name := map[string]string{"io.containerd.image.name": "docker.io/library/" + repoTag, "org.opencontainers.image.ref.name": r.Version}
	var top descriptor
	if len(manifests) == 1 {
		top = manifests[0]
	} else {
		idx, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests})
		if err != nil {
			return err
		}
		b := newBlob(idx)
		blobs[b.digest] = b.data
		top = b.desc("application/vnd.oci.image.index.v1+json")
	}
	top.Annotations = name
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []descriptor{top}})
	if err != nil {
		return err
	}
	files := []Entry{
		{Path: "oci-layout", Mode: 0o644, Data: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{Path: "index.json", Mode: 0o644, Data: index},
		{Path: "blobs", Dir: true, Mode: 0o755},
		{Path: "blobs/sha256", Dir: true, Mode: 0o755},
	}
	if len(legacy) == 1 {
		m, _ := json.Marshal([]map[string]any{{"Config": legacy[0].Config, "RepoTags": []string{repoTag}, "Layers": legacy[0].Layers}})
		files = append(files, Entry{Path: "manifest.json", Mode: 0o644, Data: m})
	}
	digests := make([]string, 0, len(blobs))
	for d := range blobs {
		digests = append(digests, d)
	}
	sort.Strings(digests)
	for _, d := range digests {
		files = append(files, Entry{Path: "blobs/sha256/" + d[7:], Mode: 0o644, Data: blobs[d]})
	}
	return WriteTar(w, files, r.Epoch, "")
}
