package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRelayEvidenceMatrixIsRevisionBoundAndDoesNotInventAnAggregate(t *testing.T) {
	statusPayload, err := assets.ReadFile("static/relay_runtime_status.js")
	if err != nil {
		t.Fatal(err)
	}
	matrixPayload, err := assets.ReadFile("static/relay_evidence_matrix.js")
	if err != nil {
		t.Fatal(err)
	}
	matrix := string(matrixPayload)
	for _, forbidden := range []string{"fetch(", "localStorage", "sessionStorage", "indexedDB", "document.", "Provider Select", "overallAvailability"} {
		if strings.Contains(matrix, forbidden) {
			t.Errorf("relay evidence matrix must remain pure and non-authoritative; found %q", forbidden)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the relay evidence matrix contract")
	}
	script := string(statusPayload) + "\n" + matrix + `
const assert = require("node:assert/strict");
const api = OpenFieldRelayEvidenceMatrix;
const window = (hours, expectedSlots, reservations, pending, passed, failed, suppressed, availabilityBps, coverageBps, state, server = false) => {
  const result = {hours, expectedSlots, reservations, pending, passed, failed, suppressed, conclusive: passed + failed, availabilityBps, coverageBps};
  result[server ? "sloState" : "evidenceState"] = state;
  return Object.freeze(result);
};
const event = Object.freeze({outcome:"passed",stage:"complete",occurredAt:"2026-07-29T12:30:00Z"});
const server = revision => Object.freeze({schemaVersion:1,configured:true,vantage:"server",intervalSeconds:3600,dailyBudget:24,sloTargetBps:9500,sourceRevision:revision,budgetUsed24h:20,windows:Object.freeze([
  window(24,24,20,0,20,0,0,10000,8333,"meeting",true),window(168,168,20,0,20,0,0,10000,1190,"insufficient",true),window(720,720,20,0,20,0,0,10000,277,"insufficient",true)]),events:Object.freeze([event])});
const participant = (vantage, revision) => Object.freeze({schemaVersion:1,configured:true,vantage,intervalSeconds:3600,dailyBudget:24,sourceRevision:revision,budgetUsed24h:20,...(vantage==="agent"?{eligibleAgents:2}:{}),windows:Object.freeze([
  window(24,24,20,0,19,1,0,9500,8333,"available"),window(168,168,20,0,19,1,0,9500,1190,"insufficient"),window(720,720,20,0,19,1,0,9500,277,"insufficient")]),events:Object.freeze([event])});
const input = {role:"owner",server:server(17),agent:participant("agent",17),viewer:participant("viewer",17)};
const ready = api.resolve(input);
assert.ok(Object.isFrozen(ready)); assert.ok(Object.isFrozen(ready.rows)); assert.ok(ready.rows.every(Object.isFrozen));
assert.deepEqual(Object.keys(ready).sort(), ["boundary","label","mode","rows"]);
assert.equal(ready.mode,"verified"); assert.match(ready.label,/revision 17.*三视角证据均可核对/);
assert.match(ready.boundary,/不共用分母、不取平均.*不产生新的 SLO/);
assert.deepEqual(ready.rows.map(row=>row.vantage),["server","agent","viewer"]);
assert.match(ready.rows[1].detail,/可用率 95\.00%.*覆盖率 83\.33%.*20\/24/);
const drift = api.resolve({...input,viewer:participant("viewer",18)});
assert.equal(drift.mode,"empty"); assert.match(drift.label,/Server 17 \/ Agent 17 \/ Viewer 18/); assert.match(drift.boundary,/不能合并/);
const insufficientAgent = {...input.agent,windows:[window(24,24,10,0,10,0,0,10000,4166,"insufficient"),...input.agent.windows.slice(1)]};
const insufficient = api.resolve({...input,agent:insufficientAgent});
assert.equal(insufficient.mode,"empty"); assert.match(insufficient.label,/2\/3 视角证据可判断/); assert.match(insufficient.boundary,/不生成综合成功、失败或可用率/);
const missingServer = {...input.server,windows:[window(24,24,20,0,18,2,0,9000,8333,"missing",true),...input.server.windows.slice(1)]};
const attention = api.resolve({...input,server:missingServer});
assert.equal(attention.mode,"attention"); assert.match(attention.label,/Server 未达到自身 SLO/);
const disabledViewer = {schemaVersion:1,configured:false,vantage:"viewer",intervalSeconds:0,dailyBudget:0,sourceRevision:0,budgetUsed24h:0,windows:[],events:[]};
const disabled = api.resolve({...input,viewer:disabledViewer});
assert.equal(disabled.mode,"disabled"); assert.match(disabled.label,/2\/3 已启用/); assert.match(disabled.boundary,/未启用不是失败样本/);
assert.equal(api.resolve({...input,role:"member"}),null);
assert.equal(api.resolve({...input,providerId:"private"}),null);
assert.equal(api.resolve({...input,viewer:{...input.viewer,browserIds:["private"]}}),null);
assert.equal(api.resolve({...input,server:{...input.server,windows:[{...input.server.windows[0],availabilityBps:9999},...input.server.windows.slice(1)]}}),null);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("relay evidence matrix executable contract failed: %v\n%s", err, output)
	}
}
