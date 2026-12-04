package sentinel.policy

import rego.v1

default authorization := {}

authorization := data.sentinel_operator_actions if {
    is_object(data.sentinel_operator_actions)
}

decisions := {"revision": "sentinel-containment-v1", "actions": actions}

actions := {runtime_id: action_for(runtime_id, assessment) |
    some runtime_id, assessment in input.assessments
}

action_for(runtime_id, assessment) := "QUARANTINE" if {
    assessment.risk_level in {"MEDIUM", "HIGH"}
    object.get(authorization, runtime_id, "MONITOR") == "QUARANTINE"
} else := "MARK_SUSPICIOUS" if {
    assessment.risk_level in {"MEDIUM", "HIGH"}
    object.get(authorization, runtime_id, "MONITOR") == "MARK_SUSPICIOUS"
} else := "MONITOR"
