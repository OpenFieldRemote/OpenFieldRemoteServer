package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestPolicyTemplateValidatorHasNoMutationAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/policy_templates.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.", ".click(", ".submit("} {
		if strings.Contains(module, forbidden) {
			t.Errorf("policy template validator contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{"function validTemplate(value)", "function validList(value)", "function validMutation(value)", "function validDeletion(value, id, revision)", "function preset(value)", "Object.freeze({ validTemplate, validList, validMutation, validDeletion, preset })"} {
		if !strings.Contains(module, contract) {
			t.Errorf("policy template validator is missing %q", contract)
		}
	}
}

func TestPolicyTemplateExecutableExactSchemaAndPresetBoundary(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/policy_templates.js");
const api = globalThis.OpenFieldPolicyTemplates;
const template = {allowedCapabilities:["screen","terminal"],createdAt:"2026-07-29T10:00:00Z",enforced:true,id:"policy-template-abcdefghijklmnop",maxSessionDuration:"30m",maxTrustLease:"8h",name:"临时支持",revision:1,updatedAt:"2026-07-29T10:00:00Z"};
assert.ok(Object.isFrozen(api));
assert.ok(api.validTemplate(template));
assert.ok(api.validList({schemaVersion:1,maxTemplates:32,templates:[template]}));
assert.ok(api.validMutation({schemaVersion:1,template}));
assert.ok(api.validDeletion({schemaVersion:1,deleted:true,id:template.id,revision:1},template.id,1));
const preset = api.preset(template);
assert.deepEqual(preset,{enforced:true,maxTrustLease:"8h",maxSessionDuration:"30m",allowedCapabilities:["screen","terminal"]});
assert.ok(Object.isFrozen(preset) && Object.isFrozen(preset.allowedCapabilities));
for (const changed of [
  {...template, deviceIds:[]}, {...template, allowedCapabilities:["terminal","screen"]}, {...template, allowedCapabilities:["camera"]},
  {...template, revision:0}, {...template, updatedAt:"invalid"}, {...template, name:" bad "},
  {...template, enforced:false},
]) assert.equal(api.validTemplate(changed),false);
assert.equal(api.validList({schemaVersion:1,maxTemplates:32,templates:[template,{...template}]}),false);
assert.equal(api.validList({schemaVersion:1,maxTemplates:32,templates:[template],targets:[]}),false);
assert.equal(api.preset({...template,deviceId:"host-secret"}),null);
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("policy template executable contract failed: %v\n%s", err, output)
	}
}

func TestPolicyTemplateDOMAndNoAutomaticApplyContract(t *testing.T) {
	page, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	app, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, javascript := string(page), string(app)
	for _, contract := range []string{`id="policy-template-card"`, `id="policy-template-select"`, `id="apply-policy-template"`, `填入批量表单`, `不会选择设备、预览或下发`, `仍须手动选择目标并重新预览精确设备修订`, `<script src="/policy_templates.js" defer></script>`} {
		if !strings.Contains(html, contract) {
			t.Errorf("policy template DOM is missing %q", contract)
		}
	}
	for _, contract := range []string{`fetch("/api/v1/team/policy-templates"`, `expectedRevision: selected.revision`, `policyTemplates?.validList?.(payload)`, `policyTemplates?.validMutation?.(payload)`, `policyTemplates?.validDeletion?.(payload`, `setTeamPolicyCapabilities("data-team-policy-batch-capability", preset.allowedCapabilities)`, `未选择设备、未预览、未写入策略，也未联系 Agent`} {
		if !strings.Contains(javascript, contract) {
			t.Errorf("policy template browser contract is missing %q", contract)
		}
	}
	start := strings.Index(javascript, "function applySelectedPolicyTemplate()")
	if start < 0 {
		t.Fatal("cannot isolate template fill boundary")
	}
	end := strings.Index(javascript[start:], "async function loadPolicyTemplates()")
	if end < 0 {
		t.Fatal("cannot isolate template fill boundary")
	}
	fill := javascript[start : start+end]
	for _, forbidden := range []string{"fetch(", "buildExactTeamPolicyTargets", "previewTeamTrustPolicyBatch", "applyTeamTrustPolicyBatch", ".selected.add", ".click(", ".submit("} {
		if strings.Contains(fill, forbidden) {
			t.Errorf("template fill path gained automatic authority %q", forbidden)
		}
	}
}
