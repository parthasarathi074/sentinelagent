package sentinelagent.authz

import rego.v1

default decision := {
    "action": "DENY",
    "allowed": false,
    "reasons": ["DEFAULT_FAIL_CLOSED_DENY"],
    "policy_version": "1.0",
}

# Quarantined agents or failed authorization checks are always denied.
decision := {
    "action": "DENY",
    "allowed": false,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.agent_status == "QUARANTINED"
    reasons := ["AGENT_ALREADY_QUARANTINED"]
} else := {
    "action": "QUARANTINE",
    "allowed": false,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.risk_classification == "COLLUSIVE"
    reasons := array.concat(["COLLUSIVE_BEHAVIOR_DETECTED"], input.reasons)
} else := {
    "action": "QUARANTINE",
    "allowed": false,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.risk_level == "HIGH"
    reasons := array.concat(["HIGH_RISK_THRESHOLD_EXCEEDED"], input.reasons)
} else := {
    "action": "QUARANTINE",
    "allowed": false,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.risk_score >= 50
    reasons := array.concat(["RISK_SCORE_QUARANTINE_THRESHOLD"], input.reasons)
} else := {
    "action": "DENY",
    "allowed": false,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.authorization_result == false
    reasons := array.concat(["AUTHORIZATION_CHECK_FAILED"], input.reasons)
} else := {
    "action": "MARK_SUSPICIOUS",
    "allowed": true,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.risk_classification == "SUSPICIOUS"
    reasons := array.concat(["SUSPICIOUS_BEHAVIOR_DETECTED"], input.reasons)
} else := {
    "action": "MARK_SUSPICIOUS",
    "allowed": true,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.risk_level == "MEDIUM"
    reasons := array.concat(["MEDIUM_RISK_THRESHOLD_EXCEEDED"], input.reasons)
} else := {
    "action": "MARK_SUSPICIOUS",
    "allowed": true,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.risk_score >= 20
    reasons := array.concat(["RISK_SCORE_SUSPICIOUS_THRESHOLD"], input.reasons)
} else := {
    "action": "MONITOR",
    "allowed": true,
    "reasons": reasons,
    "policy_version": "1.0",
} if {
    input.authorization_result == true
    input.risk_classification == "NORMAL"
    input.risk_score < 20
    reasons := input.reasons
}
