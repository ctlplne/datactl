package kafka

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/ctlplne/datactl/internal/connector"
)

// Check proves the reads and names what is missing and what is too much.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	who := s.set.user
	if who == "" {
		who = "the client certificate or nobody"
	}
	rep := connector.CheckReport{Reachable: true, Identity: who, Product: "Apache Kafka", Properties: map[string]string{"cluster": s.cluster}}
	if !s.set.tls {
		rep.Warnings = append(rep.Warnings, "TLS is off: the credential and the records travel in clear text")
	}
	topics, err := s.listTopics(ctx, connector.Scope{})
	if err != nil {
		return rep, err
	}
	rep.ReadProof = fmt.Sprintf("listed %d topics without joining a consumer group; datactl never commits an offset", len(topics))
	if len(topics) == 0 {
		rep.Missing = append(rep.Missing, "discover: no topic is listed; either there is none or the user may describe none")
	}
	for _, t := range topics {
		end, err := s.offsets(ctx, t, -1)
		if errors.Is(err, connector.ErrDenied) {
			rep.Missing = append(rep.Missing, "discover: "+err.Error())
			break
		}
		if err != nil {
			return rep, err
		}
		start, err := s.offsets(ctx, t, -2)
		if err != nil {
			return rep, err
		}
		oldest, _ := ends(t.partitions, start, end, 1)
		read := false
		err = s.fetch(ctx, t.name, oldest, func(*kgo.Record) (bool, error) { read = true; return false, nil })
		switch {
		case errors.Is(err, connector.ErrDenied):
			rep.Missing = append(rep.Missing, "sample: "+err.Error())
		case err != nil:
			return rep, err
		case read:
			rep.ReadProof += "; fetched one record"
		default:
			continue // an empty topic
		}
		break
	}
	list, secured, err := s.acls(ctx)
	switch {
	case errors.Is(err, connector.ErrDenied):
		rep.Missing = append(rep.Missing, "permissions: "+err.Error())
		return rep, nil
	case err != nil:
		return rep, err
	case !secured:
		rep.Warnings = append(rep.Warnings, "the brokers have no authorizer: whoever reaches them can read, write and delete everything")
		return rep, nil
	}
	if _, err := s.brokerConfig(ctx); errors.Is(err, connector.ErrDenied) {
		rep.Missing = append(rep.Missing, "permissions: "+err.Error())
	}
	for _, b := range list {
		if b.Permission != kmsg.ACLPermissionTypeAllow || b.Principal != "User:"+s.set.user && b.Principal != "User:*" {
			continue
		}
		switch b.Operation {
		case kmsg.ACLOperationAll, kmsg.ACLOperationWrite, kmsg.ACLOperationCreate, kmsg.ACLOperationDelete, kmsg.ACLOperationAlter, kmsg.ACLOperationAlterConfigs, kmsg.ACLOperationClusterAction:
			e := fmt.Sprintf("%s on the %s %s", strings.ToLower(b.Operation.String()), strings.ToLower(b.ResourceType.String()), b.Name)
			if !slices.Contains(rep.Excess, e) {
				rep.Excess = append(rep.Excess, e)
			}
		}
		if b.ResourceType == kmsg.ACLResourceTypeGroup && b.Operation == kmsg.ACLOperationRead {
			rep.Excess = append(rep.Excess, "read on the group "+b.Name+": datactl joins no consumer group")
		}
	}
	if slices.Contains(s.set.superUsers, s.set.user) {
		rep.Excess = append(rep.Excess, "the user is a super user")
	}
	return rep, nil
}
