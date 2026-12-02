export function getEffectiveFindingStatus(finding, draftChanges = {}) {
  return String(
    draftChanges[String(finding.id)]?.status ?? finding.status ?? "pending",
  ).toLowerCase();
}

export function getVaptFindingStatusCounts(findings = [], draftChanges = {}) {
  const counts = {
    all: findings.length,
    pending: 0,
    solved: 0,
    ignore: 0,
    false_positive: 0,
  };

  findings.forEach((finding) => {
    const status = getEffectiveFindingStatus(finding, draftChanges);
    if (counts[status] != null) counts[status] += 1;
  });

  return counts;
}
