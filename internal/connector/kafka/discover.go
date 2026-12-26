package kafka

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

// Bounds of one listing.
const (
	maxTopics = 20000
	maxGroups = 5000
)

// Kinds of object.
const (
	kindCluster = "cluster"
	kindTopic   = "topic"
	kindGroup   = "consumer_group"
)

func digest(parts ...string) string {
	return strings.TrimPrefix(crypto.Digest([]byte(strings.Join(parts, "\x00"))), "sha256:")[:32]
}

func (s *session) clusterID() string          { return "kafka:" + s.cluster }
func (s *session) topicID(name string) string { return s.clusterID() + "/topic/" + name }
func (s *session) groupID(name string) string { return s.clusterID() + "/group/" + name }

// metadata asks for all topics with nil, or for none with an empty list. It
// never lets a topic be created.
func (s *session) metadata(ctx context.Context, topics []string) (*kmsg.MetadataResponse, error) {
	req := kmsg.NewPtrMetadataRequest()
	req.AllowAutoTopicCreation = false
	if topics != nil {
		req.Topics = []kmsg.MetadataRequestTopic{}
		for _, t := range topics {
			x := kmsg.NewMetadataRequestTopic()
			x.Topic = kmsg.StringPtr(t)
			req.Topics = append(req.Topics, x)
		}
	}
	resp, err := req.RequestWith(ctx, s.c)
	if err != nil {
		return nil, fail("metadata", err)
	}
	return resp, nil
}

type topic struct {
	name       string
	partitions []int32
	replicas   int
}

func (s *session) listTopics(ctx context.Context, scope connector.Scope) ([]topic, error) {
	md, err := s.metadata(ctx, nil)
	if err != nil {
		return nil, err
	}
	var out []topic
	for _, t := range md.Topics {
		if t.Topic == nil || t.IsInternal || strings.HasPrefix(*t.Topic, "__") {
			continue
		}
		name := *t.Topic
		if ok, _ := scope.Match("topic/" + name); !ok || !slices.ContainsFunc(s.set.topics, func(p string) bool { return glob(p, name) }) {
			continue
		}
		x := topic{name: name}
		for _, p := range t.Partitions {
			x.partitions = append(x.partitions, p.Partition)
			x.replicas = max(x.replicas, len(p.Replicas))
		}
		slices.Sort(x.partitions)
		out = append(out, x)
	}
	if len(out) > maxTopics {
		return nil, errors.New("kafka: more topics than one source reads; narrow the setting topics")
	}
	slices.SortFunc(out, func(a, b topic) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

func glob(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	rest, ok := strings.CutPrefix(name, parts[0])
	if !ok {
		return false
	}
	for _, x := range parts[1 : len(parts)-1] {
		i := strings.Index(rest, x)
		if i < 0 {
			return false
		}
		rest = rest[i+len(x):]
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

// offsets returns, for every partition, the offset at a time: -2 the oldest,
// -1 the end of what is committed.
func (s *session) offsets(ctx context.Context, t topic, at int64) (map[int32]int64, error) {
	req := kmsg.NewPtrListOffsetsRequest()
	req.IsolationLevel = 1
	x := kmsg.NewListOffsetsRequestTopic()
	x.Topic = t.name
	for _, p := range t.partitions {
		y := kmsg.NewListOffsetsRequestTopicPartition()
		y.Partition, y.Timestamp = p, at
		x.Partitions = append(x.Partitions, y)
	}
	req.Topics = append(req.Topics, x)
	resp, err := req.RequestWith(ctx, s.c)
	if err != nil {
		return nil, fail("list offsets", err)
	}
	out := map[int32]int64{}
	for _, tt := range resp.Topics {
		for _, p := range tt.Partitions {
			if err := code(p.ErrorCode); err != nil {
				return nil, fail("list offsets", err)
			}
			out[p.Partition] = p.Offset
		}
	}
	return out, nil
}

// topicConfigs reads retention and compaction, as far as it may.
func (s *session) topicConfigs(ctx context.Context, topics []topic) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	for chunk := range slices.Chunk(topics, 200) {
		req := kmsg.NewPtrDescribeConfigsRequest()
		for _, t := range chunk {
			r := kmsg.NewDescribeConfigsRequestResource()
			r.ResourceType, r.ResourceName = kmsg.ConfigResourceTypeTopic, t.name
			r.ConfigNames = []string{"retention.ms", "retention.bytes", "cleanup.policy"}
			req.Resources = append(req.Resources, r)
		}
		resp, err := req.RequestWith(ctx, s.c)
		if err != nil {
			return nil, fail("describe the settings of topics", err)
		}
		for _, r := range resp.Resources {
			if r.ErrorCode != 0 {
				s.note("the retention and compaction of some topics may not be read")
				continue
			}
			c := map[string]string{}
			for _, e := range r.Configs {
				if e.Value != nil {
					c[e.Name] = *e.Value
				}
			}
			out[r.ResourceName] = c
		}
	}
	return out, nil
}

// Discover lists the cluster, its topics with their columns and its consumer
// groups. The cursor is the path of the last object that was done.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	topics, err := s.listTopics(ctx, scope)
	if err != nil {
		return err
	}
	configs, err := s.topicConfigs(ctx, topics)
	if err != nil {
		return err
	}
	ref := func(id, path string) connector.Ref {
		return connector.Ref{ID: id, Path: path, Namespace: s.cluster}
	}
	if err := emit(connector.Object{Ref: ref(s.clusterID(), ""), Kind: kindCluster, Name: s.cluster, State: connector.StatePresent,
		Attributes: map[string]string{"brokers": strconv.Itoa(len(s.brokers))}}); err != nil {
		return err
	}
	// "group/" sorts before "topic/".
	if err := s.groups(ctx, func(name string, attrs map[string]string) error {
		path := "group/" + name
		if cursor != "" && path <= cursor {
			return nil
		}
		return emit(connector.Object{Ref: ref(s.groupID(name), path), Parent: s.clusterID(), Kind: kindGroup, Name: name, State: connector.StatePresent, Attributes: attrs})
	}); err != nil {
		return err
	}
	for _, t := range topics {
		path := "topic/" + t.name
		if cursor != "" && path <= cursor {
			continue
		}
		o := connector.Object{Ref: ref(s.topicID(t.name), path), Parent: s.clusterID(), Kind: kindTopic, Name: t.name, State: connector.StatePresent,
			Attributes: map[string]string{"partitions": strconv.Itoa(len(t.partitions)), "replicas": strconv.Itoa(t.replicas)}}
		for k, v := range configs[t.name] {
			o.Attributes[strings.ReplaceAll(k, ".", "_")] = v
		}
		if err := s.describeRecords(ctx, t, &o); err != nil {
			return err
		}
		if err := emit(o); err != nil {
			return err
		}
		if err := checkpoint(path); err != nil {
			return err
		}
	}
	return nil
}

// describeRecords fills in the number of records, the columns and the revision.
func (s *session) describeRecords(ctx context.Context, t topic, o *connector.Object) error {
	start, err := s.offsets(ctx, t, -2)
	var end map[int32]int64
	if err == nil {
		end, err = s.offsets(ctx, t, -1)
	}
	switch {
	case errors.Is(err, connector.ErrDenied):
		o.State, o.StateNote = connector.StateDenied, "the offsets may not be listed"
		return nil
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return err
	case err != nil:
		o.State, o.StateNote = connector.StateUnreadable, "the offsets could not be listed"
		return nil //nolint:nilerr // the state of the object says it
	}
	parts := []string{t.name}
	for _, p := range t.partitions {
		o.Rows += max(end[p]-start[p], 0)
		parts = append(parts, strconv.FormatInt(start[p], 10), strconv.FormatInt(end[p], 10))
	}
	cols, err := s.columns(ctx, t, start, end)
	switch {
	case errors.Is(err, connector.ErrDenied):
		o.State, o.StateNote = connector.StateDenied, "the records may not be read"
	case errors.Is(err, context.Canceled):
		return err
	case err != nil:
		o.State, o.StateNote = connector.StateUnreadable, "the records could not be read"
	}
	o.Columns = cols
	for _, c := range cols {
		parts = append(parts, c.Name, c.Type)
	}
	o.Ref.Revision = digest(parts...)
	return nil
}

// groups lists the consumer groups with the topics that they have offsets of.
func (s *session) groups(ctx context.Context, emit func(name string, attrs map[string]string) error) error {
	resp, err := kmsg.NewPtrListGroupsRequest().RequestWith(ctx, s.c)
	if err == nil {
		err = code(resp.ErrorCode)
	}
	if err != nil {
		if e := fail("list consumer groups", err); errors.Is(e, connector.ErrDenied) {
			s.note("consumer groups may not be listed")
			return nil
		} else {
			return e
		}
	}
	names := map[string]string{}
	for _, g := range resp.Groups {
		if g.ProtocolType == "consumer" || g.ProtocolType == "" {
			names[g.Group] = g.GroupState
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	slices.Sort(sorted)
	if len(sorted) > maxGroups {
		sorted = sorted[:maxGroups]
		s.note("there are more consumer groups than are listed")
	}
	for _, name := range sorted {
		attrs := map[string]string{"state": names[name]}
		req := kmsg.NewPtrOffsetFetchRequest()
		req.Group = name
		x := kmsg.NewOffsetFetchRequestGroup()
		x.Group = name
		req.Groups = []kmsg.OffsetFetchRequestGroup{x}
		r, err := req.RequestWith(ctx, s.c)
		if err != nil {
			s.note("the offsets of some consumer groups could not be read")
		} else {
			var read []string
			for _, t := range r.Topics {
				read = append(read, t.Topic)
			}
			for _, g := range r.Groups {
				for _, t := range g.Topics {
					if t.Topic != "" {
						read = append(read, t.Topic)
					}
				}
			}
			slices.Sort(read)
			if read = slices.Compact(read); len(read) > 0 {
				attrs["topics"] = strings.Join(read, ",")
			}
		}
		if err := emit(name, attrs); err != nil {
			return err
		}
	}
	return nil
}

// Estimate counts the topics and their records.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	topics, err := s.listTopics(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	return connector.Estimate{Objects: int64(len(topics)), ObjectsKnown: true, Requests: int64(4*len(topics) + 4)}, nil
}
