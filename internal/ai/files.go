package ai

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/tooldef"
)

// Bounds of reading a files source.
const (
	maxWalked      = 200_000
	maxConfigs     = 2000
	maxConfigBytes = 1 << 20
	maxModelBytes  = 8 << 30 // of one model file that is digested
	maxModelTotal  = 64 << 30
	sniffFrom      = 1 << 20 // files without a telling name are checked from this size on
)

var errEnough = errors.New("ai: enough read")

var mcpConfigs = []string{"mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_settings.json", "cline_mcp_settings.json", "settings.json", "config.json"}

var modelExtensions = []string{".gguf", ".safetensors", ".onnx"}

var manifestName = regexp.MustCompile(`(?i)^(docker-)?compose[\w.-]*\.ya?ml$|\.ya?ml$`)

// What is in a configuration file or a manifest that shows an AI system.
func candidate(name string) string {
	n := strings.ToLower(name)
	switch {
	case slices.Contains(mcpConfigs, n):
		return "config"
	case n == "modelfile" || strings.HasSuffix(n, ".modelfile"):
		return "modelfile"
	case n == "package.json" || n == "go.mod" || n == "pyproject.toml" || strings.HasPrefix(n, "requirements") && strings.HasSuffix(n, ".txt"):
		return "dependencies"
	case manifestName.MatchString(n):
		return "manifest"
	}
	return ""
}

// discoverFiles reads a files source with the same session, limits and
// exclusions as a scan of it.
func (s *Service) discoverFiles(ctx context.Context, tenant, source ids.UUID, b *batch, o *outcome) {
	src := scan.Source{ID: source}
	var allowed bool
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if err := scan.LoadSource(ctx, tx, &src); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT status = 'active' OR status = 'draft' FROM sources WHERE id = $1", source.String()).Scan(&allowed)
	})
	if err != nil || !allowed || src.Kind != "files" {
		o.worse("refused", "The files source is retired, paused or not a source of files.")
		return
	}
	session, _, err := s.Exec.Connect(ctx, tenant, src)
	if err != nil {
		o.worse("refused", "The files source cannot be opened. Check its settings and what the host lends.")
		return
	}
	defer func() { _ = session.Close() }()
	reader, ok := session.(connector.ObjectReader)
	if !ok {
		o.worse("refused", "The source cannot be read.")
		return
	}
	w := &walk{s: s, b: b, o: o, src: src, tenantID: tenant, reader: reader, assets: map[string]int{}}
	walked := 0
	err = session.Discover(ctx, src.Scope, "", func(obj connector.Object) error {
		walked++
		if walked > maxWalked {
			o.worse("partial", "The source has more files than one run looks at.")
			return errEnough
		}
		switch obj.State {
		case "", connector.StatePresent:
		case connector.StateExcluded:
			return nil
		case connector.StateDenied, connector.StateThrottled:
			o.worse("partial", "Some files or folders could not be read.")
			return nil
		default:
			if obj.Kind == "folder" {
				o.worse("partial", "A folder could not be opened.")
			}
			return nil
		}
		if obj.Kind != "file" {
			return nil
		}
		return w.file(ctx, obj)
	}, func(string) error { return ctx.Err() })
	switch {
	case errors.Is(err, errEnough):
	case err != nil:
		o.worse("partial", "The source could not be read to the end.")
	}
	if src.ReadMode == "metadata" {
		o.worse("partial", "The source allows only names and sizes to be read, so no file was opened.")
	}
}

type walk struct {
	tenantID ids.UUID
	s        *Service
	b        *batch
	o        *outcome
	src      scan.Source
	reader   connector.ObjectReader
	read     int
	hashed   int64
	assets   map[string]int
}

func (w *walk) add(x seen) string {
	x.Key = clipKey(x.Key)
	if i, ok := w.assets[x.Key]; ok {
		w.b.Seen[i].Facts = append(w.b.Seen[i].Facts, x.Facts...)
		return x.Key
	}
	w.assets[x.Key] = len(w.b.Seen)
	w.b.add(x)
	return x.Key
}

// open reads at most limit bytes of a file.
func (w *walk) open(ctx context.Context, obj connector.Object, limit int64) (io.ReadCloser, error) {
	r, _, err := w.reader.OpenObject(ctx, obj.Ref, connector.ReadPlan{Mode: "full", MaxBytes: limit})
	return r, err
}

func (w *walk) file(ctx context.Context, obj connector.Object) error {
	ext := strings.ToLower(path.Ext(obj.Name))
	kind := candidate(obj.Name)
	model := slices.Contains(modelExtensions, ext) || kind == "" && obj.Size >= sniffFrom
	if kind == "" && !model || w.src.ReadMode == "metadata" {
		return nil
	}
	if model {
		w.model(ctx, obj, ext)
		return nil
	}
	if w.read >= maxConfigs {
		w.o.worse("partial", "There are more configuration files than one run reads.")
		return errEnough
	}
	w.read++
	if obj.Size > maxConfigBytes {
		w.o.worse("partial", "A configuration file is too large to read.")
		return nil
	}
	f, err := w.open(ctx, obj, maxConfigBytes)
	if err != nil {
		w.o.worse("partial", "Some files or folders could not be read.")
		return nil //nolint:nilerr // one file that fails is said in the outcome, and the others are read
	}
	raw, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		w.o.worse("partial", "A file changed or could not be read to the end.")
		return nil //nolint:nilerr // as above
	}
	var keys []string
	switch kind {
	case "config":
		keys = w.config(obj, raw)
	case "modelfile":
		keys = w.modelfile(obj, raw)
	case "dependencies":
		keys = w.dependencies(obj, raw)
	case "manifest":
		keys = w.manifest(obj, raw)
	}
	w.secrets(ctx, obj, raw, keys)
	return nil
}

func where(obj connector.Object) string { return clean(obj.Ref.Path, 400) }

// model recognises model files by their first bytes and names them by the
// digest of their content.
func (w *walk) model(ctx context.Context, obj connector.Object, ext string) {
	f, err := w.open(ctx, obj, maxModelBytes+1)
	if err != nil {
		w.o.worse("partial", "Some files or folders could not be read.")
		return
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	format := ""
	switch {
	case bytes.HasPrefix(head, []byte("GGUF")):
		format = "gguf"
	case n >= 10 && binary.LittleEndian.Uint64(head) > 1 && binary.LittleEndian.Uint64(head) < 100<<20 && head[8] == '{':
		format = "safetensors"
	case ext == ".onnx" && n > 1 && head[0] == 0x08 && head[1] <= 0x20: // the version of the ONNX intermediate representation
		format = "onnx"
	}
	if format == "" {
		return
	}
	facts := []fact{{"format", format, Observed}, {"path", where(obj), Observed}, {"size_bytes", strconv.FormatInt(obj.Size, 10), Observed}}
	digest := ""
	if obj.Size <= maxModelBytes && w.hashed+obj.Size <= maxModelTotal {
		h := crypto.NewDigest()
		_, _ = h.Write(head)
		if _, err := io.Copy(h, f); err != nil {
			w.o.worse("partial", "A file changed or could not be read to the end.")
		} else {
			digest = "sha256:" + hex.EncodeToString(h.Sum(nil))
			w.hashed += obj.Size
		}
	} else {
		w.o.worse("partial", "A model file is too large for its digest to be computed.")
	}
	key := "modelfile:" + digest
	if digest == "" {
		key = "modelfile-at:" + w.src.ID.String() + "/" + where(obj)
	} else {
		facts = append(facts, fact{"digest", digest, Observed})
	}
	w.add(seen{Key: key, Kind: "model_file", Name: obj.Name, Facts: facts})
}

var packageName = regexp.MustCompile(`^@?[A-Za-z0-9][A-Za-z0-9._/@-]{0,100}$`)

// config reads the MCP servers that a client is configured to use.
func (w *walk) config(obj connector.Object, raw []byte) []string {
	var doc struct {
		MCPServers map[string]mcpEntry `json:"mcpServers"`
		Servers    map[string]mcpEntry `json:"servers"`
	}
	name := strings.ToLower(obj.Name)
	if err := json.Unmarshal(raw, &doc); err != nil {
		if name != "settings.json" && name != "config.json" {
			w.o.worse("partial", "A configuration file of an MCP client could not be read as JSON.")
		}
		return nil
	}
	if strings.Contains(name, "mcp") {
		for k, v := range doc.Servers {
			if doc.MCPServers == nil {
				doc.MCPServers = map[string]mcpEntry{}
			}
			doc.MCPServers[k] = v
		}
	}
	var names []string
	for n := range doc.MCPServers {
		names = append(names, n)
	}
	slices.Sort(names)
	var keys []string
	for _, n := range names[:min(len(names), 200)] {
		e := doc.MCPServers[n]
		x := seen{Kind: "mcp_server", Name: n, Facts: []fact{{"configured_in", where(obj), Observed}}}
		switch {
		case e.URL != "":
			// Credentials in an address are not part of who the server is, and
			// are never kept.
			u, err := url.Parse(e.URL)
			if err != nil {
				continue
			}
			u.User, u.RawQuery, u.Fragment = nil, "", ""
			address := tooldef.URL(u.String())
			if address == "" {
				continue
			}
			x.Key, x.Facts = "mcp:"+address, append(x.Facts, fact{"url", address, Observed})
		case e.Command != "":
			command, pkg := path.Base(e.Command), ""
			for _, a := range e.Args {
				if !strings.HasPrefix(a, "-") && packageName.MatchString(a) {
					pkg = a
					break
				}
			}
			x.Key = "mcp-stdio:" + command + " " + pkg
			x.Facts = append(x.Facts, fact{"command", command, Observed}, fact{"package", pkg, Observed}, fact{"transport", "stdio", Observed})
		default:
			continue
		}
		keys = append(keys, w.add(x))
	}
	return keys
}

type mcpEntry struct {
	URL     string   `json:"url"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

var fromLine = regexp.MustCompile(`(?mi)^\s*FROM\s+(\S+)`)

func (w *walk) modelfile(obj connector.Object, raw []byte) []string {
	m := fromLine.FindSubmatch(raw)
	if m == nil {
		return nil
	}
	return []string{w.add(seen{Key: "modelfile-recipe:" + w.src.ID.String() + "/" + where(obj), Kind: "model", Name: path.Base(path.Dir("/"+where(obj))) + "/" + obj.Name,
		Facts: []fact{{"base_model", clean(string(m[1]), 300), Observed}, {"path", where(obj), Observed}}})}
}

// libraries are package names that show that software uses AI.
var libraries = []string{"langchain", "langchain-core", "langgraph", "llama-index", "llama_index", "llamaindex", "crewai", "autogen", "pyautogen", "semantic-kernel", "haystack-ai", "openai", "anthropic",
	"transformers", "vllm", "litellm", "ollama", "sentence-transformers", "@modelcontextprotocol/sdk", "mcp", "fastmcp", "ai", "@ai-sdk/openai", "@anthropic-ai/sdk",
	"github.com/modelcontextprotocol/go-sdk", "github.com/sashabaranov/go-openai", "chromadb", "qdrant-client", "weaviate-client", "pymilvus", "pinecone", "faiss-cpu"}

var requirement = regexp.MustCompile(`^\s*["']?([A-Za-z0-9@][A-Za-z0-9._/@-]*)(?:\[[^\]]*\])?\s*(?:["']?\s*[:=]?\s*["']?([=<>~^!]*\s*v?\d[\w.+-]*))?`)

func (w *walk) dependencies(obj connector.Object, raw []byte) []string {
	versions := map[string]string{}
	switch {
	case strings.EqualFold(obj.Name, "package.json"):
		var doc struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			w.o.worse("partial", "A dependency file could not be read.")
			return nil
		}
		for _, m := range []map[string]string{doc.Dependencies, doc.DevDependencies} {
			for k, v := range m {
				versions[k] = v
			}
		}
	default:
		for line := range strings.Lines(string(raw)) {
			t := strings.TrimPrefix(strings.TrimSpace(line), "require ")
			if m := requirement.FindStringSubmatch(t); m != nil {
				versions[strings.ToLower(m[1])] = strings.TrimSpace(m[2])
			}
		}
	}
	var keys []string
	for _, lib := range libraries {
		v, ok := versions[lib]
		if !ok {
			continue
		}
		at := where(obj)
		if v != "" {
			at += " (" + clean(v, 60) + ")"
		}
		keys = append(keys, w.add(seen{Key: "framework:" + lib, Kind: "framework", Name: lib, Facts: []fact{{"used_in", at, Observed}}}))
	}
	return keys
}

var imageLine = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*["']?([^\s"'#]+)`)

// images are container images that run AI software.
var images = []struct{ part, kind, name string }{
	{"vllm", "model_runtime", "vllm"}, {"ollama", "model_runtime", "ollama"}, {"text-generation-inference", "model_runtime", "text-generation-inference"}, {"llama.cpp", "model_runtime", "llama.cpp"},
	{"localai", "model_runtime", "localai"}, {"litellm", "model_gateway", "litellm"}, {"qdrant", "vector_store", "qdrant"}, {"weaviate", "vector_store", "weaviate"}, {"milvus", "vector_store", "milvus"},
	{"chroma", "vector_store", "chroma"}, {"pgvector", "vector_store", "pgvector"}, {"open-webui", "application", "open-webui"}, {"langflow", "application", "langflow"}, {"flowise", "application", "flowise"},
}

func (w *walk) manifest(obj connector.Object, raw []byte) []string {
	var keys []string
	for _, m := range imageLine.FindAllSubmatch(raw, 200) {
		image := clean(string(m[1]), 300)
		lower := strings.ToLower(image)
		if at := strings.LastIndex(lower, "/"); at >= 0 && !strings.Contains(lower[at:], "vllm") {
			lower = lower[strings.LastIndex(lower[:at], "/")+1:]
		}
		for _, k := range images {
			if strings.Contains(lower, k.part) {
				keys = append(keys, w.add(seen{Key: "deployment:" + w.src.ID.String() + "/" + where(obj) + "#" + k.name, Kind: k.kind, Name: k.name,
					Facts: []fact{{"image", image, Observed}, {"declared_in", where(obj), Observed}, {"software", k.name, Inferred}}}))
				break
			}
		}
	}
	return keys
}

// secrets notes that a file of an AI system holds credentials: their class and
// line, never anything of the value.
func (w *walk) secrets(ctx context.Context, obj connector.Object, raw []byte, keys []string) {
	if len(keys) == 0 || w.s.Engine == nil {
		return
	}
	eng, err := w.s.Engine(ctx, w.tenantID)
	if err != nil {
		w.o.worse("partial", "The files could not be checked for secrets.")
		return
	}
	var found []string
	for _, m := range eng.Scan(&classify.Input{Text: string(raw), Container: strings.ToLower(obj.Name)}) {
		if !strings.HasPrefix(m.Class, "credential.") || m.Start > len(raw) {
			continue
		}
		at := m.Class + " in " + where(obj) + " line " + strconv.Itoa(1+bytes.Count(raw[:m.Start], []byte("\n")))
		if !slices.Contains(found, at) {
			found = append(found, at)
		}
	}
	for _, k := range keys {
		i := w.assets[k]
		for _, at := range found[:min(len(found), 20)] {
			w.b.Seen[i].Facts = append(w.b.Seen[i].Facts, fact{"secret_in_file", at, Observed})
		}
	}
}
