# Pipeline handoffs

Each step must emit exactly the facts and decisions that subsequent steps need.
A consumer must never reconstruct or guess what an earlier step did. When a
consumer needs more information, update the producer and its output schema.

- The collector records each cryptographic use, its algorithms and parameters,
  and the source evidence and context for that use.
- The evaluator records the PQ classification of each alternative, whether
  migration is needed, whether a path is available, and the basis for its
  recommendation.
- The reporter renders the evaluator’s saved findings and projects the inventory
  to CycloneDX. It must not infer algorithms from prose or reassess a verdict.

Every JSON artifact has one current schema. Its producer validates the finished
artifact against that schema before handing it off or publishing it. Fix invalid
output in the producer. Keep structural rules in the schema and remove duplicate
field checks. Verify evidence references against the actual source.

Use an explicit `unknown` when the evidence cannot establish a value. A missing
required field is a producer error. Do not support superseded formats, repair
them on read, or add compatibility fallbacks.
