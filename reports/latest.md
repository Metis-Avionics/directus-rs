# MITRE attack-surface report — matchgorithm validated use case

- interchange: mitred.interchange.v1 (21 nodes, 19 edges) — directus-schema::interchange emitter — shadow_selftest fixture registry seed (authors/blog_posts/tags/blog_posts_tags junction + policy-admin)
- findings: mitred.findings.v1 (11 findings, 0 tested-by edges) — mitred-scanners findings ingest — mitred.findings/v1 (tool=aggregate, posture=passive, at=2026-12-16T04:18:25Z, target=http://127.0.0.1:8057); observations=11, labelled=11, unlabelled-severity=0, exploit-qualified=0, anchors=0, tested-by kept/dropped=0/2
- catalog: 6 techniques / 6 tactics / 2 mitigations / 2 patterns / 2 weaknesses / 6 defenses
- mapping: assignment cost 12.0000, 0 technique(s) unmapped — matchgorithm mapping (seed 42, stamp 13679457532755275413)

## col:authors (heat 0.50, gap rank 20)
- technique: T1059.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DiskEncryption
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1059.001: mitigated, no TESTED_BY evidence

## col:blog_posts (heat 0.50, gap rank 1)
- technique: T1071.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:NetworkTrafficAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1071.001: mitigated, no TESTED_BY evidence

## col:blog_posts_tags (heat 0.50, gap rank 2)
- technique: T1078 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1078: mitigated, no TESTED_BY evidence

## col:tags (heat 0.50, gap rank 21)
- technique: T1098 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1098: mitigated, no TESTED_BY evidence

## fld:authors.country (heat 0.50, gap rank 3)
- technique: T1110.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:CredentialRotation
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1110.001: mitigated, no TESTED_BY evidence

## fld:authors.id (heat 0.50, gap rank 4)
- technique: T1595.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.002: mitigated, no TESTED_BY evidence

## fld:authors.name (heat 0.00, gap rank 5)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts.author (heat 0.00, gap rank 6)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts.id (heat 0.00, gap rank 7)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts.published (heat 0.00, gap rank 8)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts.title (heat 0.00, gap rank 9)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts.views (heat 0.00, gap rank 10)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts_tags.id (heat 0.00, gap rank 11)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts_tags.post (heat 0.00, gap rank 12)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:blog_posts_tags.tag (heat 0.00, gap rank 13)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:tags.id (heat 0.00, gap rank 14)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:tags.tag (heat 0.00, gap rank 15)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## pol:policy-admin (heat 0.00, gap rank 16)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:blog_posts-author (heat 0.00, gap rank 17)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:blog_posts_tags-post (heat 0.00, gap rank 18)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:blog_posts_tags-tag (heat 0.00, gap rank 19)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## Coverage honesty (computed)

- techniques in surface: 6
- test-covered: 0
- defense-mitigated: 6
- D3FEND coverage: 100.0% computed (6/6 surface techniques countered by >= 1 defense) — a computed figure, not a claim
- contracts: mitred.heatmap.v1 heatmap vectors, mitred.interchange.v1 interchange, mitred.findings.v1 findings
