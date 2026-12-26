package api

import (
	"encoding/json"
	"fmt"
	"path"
	"reflect"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// publicNames are the schema names of types whose own name says too little
// outside their package, or that another package uses as well. Schema names
// are public: clients generate code from them. So they are written down here
// instead of being derived from the order in which packages register, where a
// new type could take the name of an old one.
var publicNames = map[string]string{ //nolint:gosec // schema names, not credentials
	"ai.Account":             "AIAccount",
	"ai.Asset":               "AIAsset",
	"ai.Change":              "AIDefinitionChange",
	"ai.Conflict":            "AIConflict",
	"ai.Decision":            "AIStatusDecision",
	"ai.Destination":         "AIReachDestination",
	"ai.Detail":              "AIAssetDetail",
	"ai.DiscoverySource":     "AIDiscoverySource",
	"ai.Duplicate":           "AIDuplicate",
	"ai.Edit":                "AIAssetEdit",
	"ai.Entry":               "AIEntry",
	"ai.Fact":                "AIFact",
	"ai.Fix":                 "AIReachChange",
	"ai.ImportRequest":       "AIImportRequest",
	"ai.ImportResult":        "AIImportResult",
	"ai.ImportRow":           "AIImportRow",
	"ai.Link":                "AILink",
	"ai.Reach":               "AIReach",
	"ai.Reached":             "AIReached",
	"ai.Reconciliation":      "AIReconciliation",
	"ai.Review":              "AIReview",
	"ai.SourceInput":         "AIDiscoverySourceInput",
	"exposure.AskChallenge":  "ExposureChallengeInput",
	"exposure.Cause":         "ExposureCause",
	"exposure.Challenge":     "ExposureChallenge",
	"exposure.Class":         "ExposureClass",
	"exposure.Detail":        "ExposureDetail",
	"exposure.Facts":         "ExposureFacts",
	"exposure.Factor":        "ExposureFactor",
	"exposure.Item":          "ExposureItem",
	"exposure.Move":          "ExposureMove",
	"exposure.Movement":      "ExposureMovement",
	"exposure.NewWeights":    "ExposureWeightsInput",
	"exposure.OpenedCase":    "ExposureOpenedCase",
	"exposure.Preview":       "ExposurePreview",
	"exposure.SourceStatus":  "ExposureSourceStatus",
	"exposure.ToCases":       "ExposureCasesInput",
	"exposure.ToChange":      "ExposureChangeInput",
	"exposure.Version":       "ExposureWeightsVersion",
	"exposure.Weights":       "ExposureWeights",
	"reviews.Applied":        "AccessReviewChange",
	"reviews.Campaign":       "AccessReview",
	"reviews.Decision":       "AccessReviewDecision",
	"reviews.Input":          "AccessReviewInput",
	"reviews.Item":           "AccessReviewItem",
	"reviews.Scope":          "AccessReviewScope",
	"reviews.TakesAway":      "AccessReviewTakesAway",
	"export.Input":           "ExportStreamInput",
	"export.Settings":        "ExportSettings",
	"export.Stream":          "ExportStream",
	"access.Approval":        "AccessApproval",
	"access.Explanation":     "AccessExplanation",
	"access.Fix":             "AccessFix",
	"access.FixStep":         "AccessFixStep",
	"access.Impact":          "AccessImpact",
	"access.LinkInput":       "IdentityLinkInput",
	"access.Loss":            "AccessLoss",
	"access.PathInfo":        "AccessPath",
	"access.Reach":           "AccessReach",
	"access.Reached":         "AccessReached",
	"access.Reader":          "AccessReader",
	"api.VerifyOut":          "AuditChainCheck",
	"audit.Actor":            "AuditActor",
	"audit.Break":            "AuditChainBreak",
	"audit.Record":           "AuditRecord",
	"audit.Target":           "AuditTarget",
	"authn.Invited":          "UserInvited",
	"bundle.Binding":         "PolicyBinding",
	"bundle.Host":            "UpstreamHost",
	"bundle.Signed":          "SignedBundle",
	"remote.Answer":          "WorkerFrameAnswer",
	"remote.Hello":           "WorkerHello",
	"cases.Asked":            "CaseAsked",
	"cases.Calendar":         "CaseCalendar",
	"cases.Event":            "CaseEvent",
	"cases.Example":          "CaseExample",
	"cases.Exception":        "CaseException",
	"cases.Facts":            "CaseFacts",
	"cases.Goal":             "CaseGoal",
	"cases.Link":             "CaseLink",
	"cases.New":              "NewCase",
	"cases.Plan":             "CasePlan",
	"cases.Room":             "CaseRoom",
	"cases.Rule":             "CaseRule",
	"cases.Step":             "CasePlanStep",
	"cases.Told":             "CaseMessage",
	"changes.Decision":       "ChangeDecision",
	"changes.Event":          "ChangeEvent",
	"changes.Goal":           "ChangeGoal",
	"changes.Item":           "ChangeItem",
	"changes.Keeper":         "ChangeKeeper",
	"changes.Observation":    "ChangeObservation",
	"changes.Plan":           "ChangePlan",
	"changes.PlanItem":       "ChangePlanItem",
	"changes.Progress":       "ChangeProgress",
	"changes.Proposal":       "ChangeProposal",
	"changes.Readiness":      "ChangeReadiness",
	"changes.StepInfo":       "ChangeStepInfo",
	"classifiers.Impact":     "ClassifierRuleImpact",
	"classifiers.Rule":       "ClassifierRule",
	"classify.Location":      "FindingLocation",
	"classify.Signal":        "FindingSignal",
	"connector.Column":       "ObjectColumn",
	"connector.Estimate":     "ScanEstimate",
	"connector.Operation":    "ConnectorOperation",
	"connector.Permission":   "ConnectorPermission",
	"connector.Scope":        "SourceScope",
	"connector.Setting":      "ConnectorSetting",
	"connector.Target":       "ConnectorTarget",
	"decision.Approval":      "DecisionApproval",
	"decision.Channel":       "DecisionChannel",
	"decision.Content":       "DecisionContent",
	"decision.Context":       "DecisionContext",
	"decision.Delegation":    "DecisionDelegation",
	"decision.Destination":   "DecisionDestination",
	"decision.Obligation":    "DecisionObligation",
	"decision.Observed":      "DecisionObserved",
	"decision.Outcome":       "DecisionOutcome",
	"decision.Reason":        "DecisionReason",
	"decision.Request":       "DecisionRequest",
	"decision.Resource":      "DecisionResource",
	"decision.Subject":       "DecisionSubject",
	"evidence.Export":        "EvidenceExport",
	"evidence.FileSummary":   "EvidenceFile",
	"evidence.RequestIn":     "EvidenceRequest",
	"evidence.Scope":         "EvidenceScope",
	"leaving.Report":         "LeavingReport",
	"leaving.Unfinished":     "LeavingUnfinished",
	"leaving.InForce":        "LeavingChange",
	"leaving.SourceSteps":    "LeavingSource",
	"leaving.RouteEnd":       "LeavingRoute",
	"leaving.Connected":      "LeavingConnection",
	"explorer.Ref":           "ObjectRef",
	"explorer.Review":        "FindingReview",
	"explorer.ReviewInput":   "FindingReviewInput",
	"explorer.ReviewOut":     "FindingReviewed",
	"explorer.Similar":       "SimilarFindings",
	"gatewayctl.Accepted":    "GatewayRecordsAccepted",
	"gatewayctl.Batch":       "GatewayRecordBatch",
	"gatewayctl.Destination": "Destination",
	"gatewayctl.Group":       "GatewayGroup",
	"gatewayctl.Heartbeat":   "GatewayHeartbeat",
	"gatewayctl.Issued":      "GrantIssued",
	"gatewayctl.KeysOut":     "GatewayKeys",
	"gatewayctl.Record":      "GatewayRecord",
	"gatewayctl.Release":     "GatewayRelease",
	"gatewayctl.Route":       "GatewayRoute",
	"identity.Change":        "RoleMappingChange",
	"identity.Config":        "IdentityProviderConfig",
	"identity.CertView":      "IdentityCertificate",
	"identity.Credential":    "ScimCredential",
	"identity.NewCredential": "ScimCredentialIssued",
	"identity.Domain":        "IdentityDomain",
	"identity.Input":         "IdentityProviderInput",
	"identity.Mapping":       "RoleMapping",
	"identity.OIDCSettings":  "IdentityOidcSettings",
	"identity.Offer":         "SsoOffer",
	"identity.Preview":       "RoleMappingPreview",
	"identity.Provider":      "IdentityProvider",
	"identity.RotateInput":   "IdentityProviderRotation",
	"identity.SAMLSettings":  "IdentitySamlSettings",
	"identity.SecondFactor":  "IdentitySecondFactor",
	"identity.TestResult":    "SsoTestResult",
	"notify.Channel":         "NotifyChannel",
	"notify.Contact":         "NotifyContact",
	"notify.Created":         "NotifyChannelCreated",
	"notify.Delivery":        "NotifyDelivery",
	"notify.InboxOut":        "Inbox",
	"notify.Overview":        "NotifyOverview",
	"notify.ReadAll":         "InboxReadAll",
	"notify.Ref":             "NotifyChannelRef",
	"notify.Retarget":        "NotifyChannelRetarget",
	"notify.Rotated":         "NotifySecretRotated",
	"notify.SecretState":     "NotifySecretState",
	"notify.Settings":        "NotifySettings",
	"notify.Uncovered":       "NotifyUncovered",
	"policies.CheckOut":      "PolicyCheck",
	"policies.CompareOut":    "PolicyComparison",
	"policies.CreateOut":     "PolicyCreated",
	"policies.Revision":      "PolicyRevision",
	"policies.Set":           "PolicySet",
	"policy.Change":          "PolicyChange",
	"policy.Fact":            "PolicyFact",
	"policy.Finding":         "PolicyFinding",
	"policy.Group":           "PolicyGroup",
	"policy.PosError":        "PolicyProblem",
	"policy.Transition":      "PolicyTransition",
	"sources.Alert":          "SourceAlert",
	"sources.Input":          "SourceInput",
	"sources.QuietWindow":    "SourceQuietWindow",
	"sources.Removed":        "SourceRemoval",
	"stewards.Person":        "ResponsiblePerson",
	"stewards.Proposal":      "StewardshipProposal",
	"stewards.Route":         "ResponsiblePeople",
	"stewards.Suggestion":    "OwnerSuggestion",
	"stewards.Target":        "StewardshipTarget",
	"stewards.Unowned":       "UnownedObject",
	"privacy.Check":          "PrivacyIdentityCheck",
	"privacy.Checked":        "PrivacyIdentityCheckStarted",
	"privacy.Completion":     "PrivacyTaskReport",
	"privacy.Content":        "PrivacyDisclosure",
	"privacy.Event":          "PrivacyRequestEvent",
	"privacy.Gap":            "PrivacyGap",
	"privacy.Handover":       "PrivacyHandover",
	"privacy.Hold":           "PrivacyHold",
	"privacy.HoldScope":      "PrivacyHoldScope",
	"privacy.Identifier":     "PrivacyIdentifier",
	"privacy.Item":           "PrivacyDisclosedRecord",
	"privacy.Mark":           "PrivacyMark",
	"privacy.NewCheck":       "NewPrivacyIdentityCheck",
	"privacy.NewHold":        "NewPrivacyHold",
	"privacy.NewRequest":     "NewPrivacyRequest",
	"privacy.NotSearched":    "PrivacyNotSearched",
	"privacy.Record":         "PrivacyRecord",
	"privacy.RecordResult":   "PrivacyRecordResult",
	"privacy.RecordView":     "PrivacyRecordView",
	"privacy.Request":        "PrivacyRequest",
	"privacy.Review":         "PrivacyReview",
	"privacy.Rule":           "PrivacyDeadlineRule",
	"privacy.Searched":       "PrivacySearchedSource",
	"privacy.Settings":       "PrivacySettings",
	"privacy.Tally":          "PrivacyRecordCounts",
	"privacy.Task":           "PrivacyTask",
	"privacy.Value":          "PrivacyValue",
}

// schemaNamer names the schemas of the API document. Two types with one name
// stop the program at its start, and with it every test. A body that is written
// inside an operation is named after the operation that is being registered.
func schemaNamer(op *registration) func(t reflect.Type, hint string) string {
	taken := map[string]reflect.Type{}
	return func(t reflect.Type, hint string) string {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		name := op.name(t, hint)
		if t == reflect.TypeFor[json.RawMessage]() {
			return name // stands for any JSON and gets no schema of its own
		}
		if prev, ok := taken[name]; ok && prev != t {
			panic(fmt.Sprintf("api: the schema name %s stands for %s and for %s; give one of them another name in publicNames", name, prev, t))
		}
		taken[name] = t
		return name
	}
}

// registration is the operation that is being registered, with the types of its
// bodies.
type registration struct {
	id      string
	in, out reflect.Type
}

func bodyOf[T any]() reflect.Type {
	if f, ok := reflect.TypeFor[T]().FieldByName("Body"); ok {
		return f.Type
	}
	return nil
}

func (r *registration) name(t reflect.Type, hint string) string {
	if t.Name() == "" {
		var name string
		for _, word := range strings.Split(r.id, "-") {
			if word != "" {
				name += strings.ToUpper(word[:1]) + word[1:]
			}
		}
		switch t {
		case r.in:
			return name + "Request"
		case r.out:
			return name + "Response"
		}
		return name + huma.DefaultSchemaNamer(t, hint)
	}
	base, args, generic := strings.Cut(t.Name(), "[")
	name := renamed(path.Base(t.PkgPath()) + "." + base)
	if generic {
		for _, arg := range strings.Split(strings.TrimSuffix(args, "]"), ",") {
			if inner, ok := strings.CutPrefix(arg, "[]"); ok {
				name, arg = name+"List", inner
			}
			name += renamed(path.Base(strings.TrimPrefix(arg, "*")))
		}
	}
	return name
}

// renamed looks up a name such as cases.Plan. Types inside a function start
// with a small letter and are listed like the others.
func renamed(qualified string) string {
	i := strings.LastIndexByte(qualified, '.') + 1
	name := strings.ToUpper(qualified[i:i+1]) + qualified[i+1:]
	if n, ok := publicNames[qualified[:i]+name]; ok {
		return n
	}
	return name
}
