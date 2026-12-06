# SentinelAgent Detection & Risk Engine

## 1. Five Detection Dimensions

Implemented in [detection_engine.py](file:///C:/Users/nittu/Downloads/sentinelagent-initial-repository/sentinelagent/src/sentinelagent/detection_engine.py):

1. **Behavioral Detection (`BehavioralDetector`)**
   - High communication volume (`behavioral_high_volume_count`, default `6`)
   - Repeated failed operations (`AGENT_EXECUTION_FAILED`, timeouts, or `DENY` decisions >= `behavioral_failure_threshold`, default `2`)
   - Abnormal target fan-out (`distinct_targets >= behavioral_target_fanout_threshold`, default `4`)
   - Unexpected operations relative to `baseline_actions` or explicit suspicious action patterns.

2. **Temporal Detection (`TemporalDetector` & `CrossBatchAnalyzer`)**
   - Short-window bursts (`>= temporal_burst_count`, default `4`, within `temporal_burst_window_seconds`, default `2.0s`)
   - Converged cross-agent coordination windows (`>= 2` distinct sources AND `>= 4` total hits targeting one runtime within `temporal_coordination_window_seconds`, default `5.0s`)
   - Low-intensity periodic coordination (`>= 3` evenly spaced events within a batch, OR `>= 4` evenly spaced events accumulated across batches in `CrossBatchAnalyzer` with interval `>= 3.0s` and coefficient of variation `<= 0.10`)

3. **Graph Detection (`GraphDetector` & `FalkorDBInteractionGraph`)**
   - Repeated directed interactions (`count > 1`)
   - Shared-target clusters (`>= 2` distinct sources repeatedly contacting one target)
   - Reciprocal repeated pairs (`A <-> B`)
   - 3-node triangular communication clusters (`A -> B`, `B -> C`, `A -> C`)
   - Backed by `FalkorDBInteractionGraph` (Cypher queries over `Agent`, `INTERACTS_WITH`, `SecurityEvent` nodes) when configured, or `InteractionGraph` locally. FalkorDB errors are explicitly surfaced via `graph_backend_status`.

4. **Policy Violation Detection (`PolicyViolationDetector`)**
   - Edge authorization `DENY` events
   - `POLICY_VIOLATION` events (replay/spoofing)
   - Suspicious `APPROVAL_VERIFICATION` denials (`INVALID_SIGNATURE`, `REPLAYED`, `OPERATION_MISMATCH`, etc.)
   - Privileged permission probes (`admin:*`, `policy:*`, `role:*`, `root:*`).

5. **Data Impact Detection (`DataImpactDetector`)**
   - Repeated modifications to the same `resource_id` (`>= data_repeated_modification_threshold`, default `2`)
   - Abnormal resource access fan-out (`>= data_resource_fanout_threshold`, default `5`)
   - Multi-agent propagation chains (`resource_id` or `payload_hash` traversing `>= 3` distinct agents)
   - Explicit poisoned-data indicators in event action/metadata.

## 2. Weighted Risk Engine

Implemented in [risk_engine.py](file:///C:/Users/nittu/Downloads/sentinelagent-initial-repository/sentinelagent/src/sentinelagent/risk_engine.py) (`RiskEngine`, `RiskConfig`):

- **Default dimension weights (sum = 1.0):**
  - `behavioral`: `0.20`
  - `temporal`: `0.20`
  - `graph`: `0.20`
  - `policy`: `0.25`
  - `data_impact`: `0.15`
- **Classification rules:**
  - `COLLUSIVE`: `weighted_score >= 0.50` **AND** at least `2` dimensions triggered **AND** at least one coordination signal (`graph` or `temporal`). Prevents single-dimension spikes from being misclassified as collusion.
  - `SUSPICIOUS`: `weighted_score >= 0.25` **OR** any single non-graph dimension score `>= 0.45` (in `AnalysisEngine.analyze()`, `graph`-only scores below `0.25` with zero behavioral/temporal/policy/data_impact signals remain `NORMAL` to avoid small-mesh topology false positives).
  - `NORMAL`: otherwise.
- **Output fields (`RiskAssessment`):** `agent_id`, `edge_ids`, `event_ids`, `dimensions_triggered`, `dimension_scores`, `dimension_weights`, `risk_score`, `risk_score_100`, `confidence`, `classification`, `evidence`, `reasons`, `timestamp`, `recommended_response` (`MONITOR`, `MARK_SUSPICIOUS`, `QUARANTINE`, `DENY`).
