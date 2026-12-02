import assert from "node:assert/strict";
import {
  getEffectiveFindingStatus,
  getVaptFindingStatusCounts,
} from "../src/utils/vaptFindingStatus.js";

const findings = [
  { id: "1", status: "pending" },
  { id: "2", status: "pending" },
  { id: "3", status: "solved" },
  { id: "4", status: "ignore" },
];

const drafts = {
  1: { status: "false_positive" },
  2: { status: "solved" },
  4: { status: "pending" },
};

assert.equal(getEffectiveFindingStatus(findings[0], drafts), "false_positive");
assert.deepEqual(getVaptFindingStatusCounts(findings, drafts), {
  all: 4,
  pending: 1,
  solved: 2,
  ignore: 0,
  false_positive: 1,
});
assert.deepEqual(getVaptFindingStatusCounts(findings), {
  all: 4,
  pending: 2,
  solved: 1,
  ignore: 1,
  false_positive: 0,
});

console.log("vapt finding status tests passed");
