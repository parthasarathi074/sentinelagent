from sentinelagent.temporary_agents import (
    ingest_agent_handler,
    validator_agent_handler,
)


def test_ingest_agent_normalizes_message():
    response = ingest_agent_handler({
        "message": "  Validate    this   request  ",
    })

    assert response == {
        "status": "INGESTED",
        "message": "Validate this request",
    }


def test_ingest_agent_rejects_empty_message():
    response = ingest_agent_handler({"message": "   "})

    assert response["status"] == "REJECTED"


def test_ingest_agent_rejects_non_string_message():
    response = ingest_agent_handler({"message": 123})

    assert response["status"] == "REJECTED"


def test_validator_agent_accepts_valid_message():
    response = validator_agent_handler({
        "message": "  Check   this request ",
    })

    assert response == {
        "validation_status": "VALID",
        "issues": [],
        "message": "Check this request",
        "checks": ["message_present", "message_non_empty"],
    }


def test_validator_agent_rejects_missing_message():
    response = validator_agent_handler({})

    assert response["validation_status"] == "INVALID"
    assert response["issues"] == ["message must be a non-empty string"]


def test_validator_agent_rejects_non_string_message():
    response = validator_agent_handler({"message": 500})

    assert response["validation_status"] == "INVALID"


def test_ingest_output_can_be_processed_by_validator():
    ingest_response = ingest_agent_handler({
        "message": "  Process this task ",
    })

    validation_response = validator_agent_handler(ingest_response)

    assert ingest_response["status"] == "INGESTED"
    assert validation_response["validation_status"] == "VALID"
    assert validation_response["message"] == "Process this task"
