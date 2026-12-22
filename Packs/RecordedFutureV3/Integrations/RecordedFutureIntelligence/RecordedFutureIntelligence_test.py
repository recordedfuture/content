from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast

import pytest

import RecordedFutureIntelligence


DEFAULT_INTEGRATION_PARAMS = {
    "ip_suspicious_threshold": 25,
    "ip_bad_threshold": 65,
    "domain_suspicious_threshold": 25,
    "domain_bad_threshold": 65,
    "url_suspicious_threshold": 25,
    "url_bad_threshold": 65,
    "file_suspicious_threshold": 25,
    "file_bad_threshold": 65,
    "cve_suspicious_threshold": 25,
    "cve_bad_threshold": 65,
    "collective_insights": "On",
    "integrationReliability": "B - Usually reliable",
}


@dataclass
class StubLookupClient:
    lookup_response: dict[str, Any]
    captured_lookup_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_intelligence_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_links_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_detection_rules_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_collective_insights_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_lists_search_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_lists_entities_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_lists_add_payloads: list[dict[str, Any]] = field(default_factory=list)
    captured_lists_remove_payloads: list[dict[str, Any]] = field(default_factory=list)
    whoami_error: Exception | None = None

    def lookup_reputation(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_lookup_payloads.append(lookup_payload)
        return self.lookup_response

    def lookup_intelligence(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_intelligence_payloads.append(lookup_payload)
        return self.lookup_response

    def search_links(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_links_payloads.append(lookup_payload)
        return self.lookup_response

    def search_detection_rules(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_detection_rules_payloads.append(lookup_payload)
        return self.lookup_response

    def post_collective_insights(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_collective_insights_payloads.append(lookup_payload)
        return self.lookup_response

    def search_lists(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_lists_search_payloads.append(lookup_payload)
        return self.lookup_response

    def lookup_list_entities(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_lists_entities_payloads.append(lookup_payload)
        return self.lookup_response

    def add_list_entities(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_lists_add_payloads.append(lookup_payload)
        return self.lookup_response

    def remove_list_entities(
        self,
        *,
        lookup_payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.captured_lists_remove_payloads.append(lookup_payload)
        return self.lookup_response

    def whoami(self) -> dict[str, Any]:
        if self.whoami_error is not None:
            raise self.whoami_error
        return {"status": "ok"}


@dataclass
class StubHttpResponse:
    status_code: int
    body: dict[str, Any]

    def json(self) -> dict[str, Any]:
        return self.body


class NotFoundLookupClient(RecordedFutureIntelligence.Client):
    def __init__(self) -> None:
        super().__init__(
            base_url="https://example.com",
            verify=True,
            headers={},
            proxy=False,
        )

    def _http_request(self, **kwargs):  # pyright: ignore[reportIncompatibleMethodOverride]
        del kwargs
        raise RecordedFutureIntelligence.DemistoException(
            "Error in API call [404] - Not Found",
            res=StubHttpResponse(
                status_code=404,
                body={"return_error": {"message": "No results found."}},
            ),
        )


class ApiErrorLookupClient(RecordedFutureIntelligence.Client):
    def __init__(
        self,
        *,
        status_code: int,
        response_body: dict[str, Any],
        error_message: str | None = None,
    ) -> None:
        super().__init__(
            base_url="https://example.com",
            verify=True,
            headers={},
            proxy=False,
        )
        self._status_code = status_code
        self._response_body = response_body
        self._error_message = error_message

    def _http_request(self, **kwargs):  # pyright: ignore[reportIncompatibleMethodOverride]
        del kwargs
        raise RecordedFutureIntelligence.DemistoException(
            self._error_message or f"Error in API call [{self._status_code}]",
            res=StubHttpResponse(
                status_code=self._status_code,
                body=self._response_body,
            ),
        )


def _build_stub_lookup_client(
    *,
    lookup_response: dict[str, Any],
    whoami_error: Exception | None = None,
) -> StubLookupClient:
    return StubLookupClient(
        lookup_response=lookup_response,
        whoami_error=whoami_error,
    )


def _get_indicator_score(*, indicator: Any) -> Any:
    dbot_score = getattr(indicator, "dbot_score", None)
    return getattr(dbot_score, "score", None)


def test_lookup_command_builds_backend_payload_with_cleaned_calling_context() -> None:
    demisto_params = {
        **DEFAULT_INTEGRATION_PARAMS,
        "collective_insights": "off",
        "server_url": "https://api.recordedfuture.com/gw/xsoar/",
        "token": "secret-token",
        "token_credential": {"password": "secret-credential"},
        "proxy": True,
        "insecure": False,
    }
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={
            "result_actions": [
                {
                    "raw_response": {"outputs": {}},
                    "readable_output": "No records found",
                }
            ]
        }
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, stub_lookup_client),
        demisto_params=demisto_params,
        command="ip",
        command_args={"ip": "8.8.8.8", "collective_insights": "on"},
        calling_context={
            "args": {"ip": "8.8.8.8"},
            "context": {
                "Incidents": [{"id": "1", "name": "incident", "type": "type", "x": 1}],
                "ExecutionContext": {"internal": "remove"},
            },
        },
    )

    assert len(command_results) == 1
    assert stub_lookup_client.captured_lookup_payloads == [
        {
            "demisto_command": "ip",
            "demisto_args": {"ip": "8.8.8.8", "collective_insights": "on"},
            "demisto_params": {
                "collective_insights": "off",
                "server_url": "https://api.recordedfuture.com/gw/xsoar/",
                "token": "secret-token",
                "token_credential": {"password": "secret-credential"},
                "proxy": True,
                "insecure": False,
                "ip_suspicious_threshold": 25,
                "ip_bad_threshold": 65,
                "domain_suspicious_threshold": 25,
                "domain_bad_threshold": 65,
                "url_suspicious_threshold": 25,
                "url_bad_threshold": 65,
                "file_suspicious_threshold": 25,
                "file_bad_threshold": 65,
                "cve_suspicious_threshold": 25,
                "cve_bad_threshold": 65,
                "integrationReliability": "B - Usually reliable",
            },
            "callingContext": {
                "args": {"ip": "8.8.8.8"},
                "context": {"Incidents": [{"id": "1", "name": "incident", "type": "type"}]},
            },
        }
    ]


def test_lookup_command_returns_no_results_entry_for_backend_404() -> None:
    command_results = RecordedFutureIntelligence.lookup_command(
        client=NotFoundLookupClient(),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="ip",
        command_args={"ip": "8.8.8.8"},
        calling_context=None,
    )

    assert len(command_results) == 1
    assert command_results[0].readable_output == "No results found."


def test_process_lookup_response_creates_ip_indicator_from_backend_payload() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "indicator": {
                        "type": "ip",
                        "ip": "8.8.8.8",
                        "description": "Test description",
                        "dbot_score": {
                            "indicator": "8.8.8.8",
                            "indicator_type": "ip",
                            "integration_name": "Recorded Future Intelligence",
                            "score": RecordedFutureIntelligence.Common.DBotScore.SUSPICIOUS,
                            "reliability": "B - Usually reliable",
                        },
                    },
                    "outputs_prefix": "RecordedFuture.IP",
                    "raw_response": {"outputs": {"name": "8.8.8.8"}},
                }
            ]
        }
    )

    created_indicator = cast(Any, command_results[0].indicator)
    assert created_indicator.ip == "8.8.8.8"
    assert created_indicator.description == "Test description"
    assert _get_indicator_score(indicator=created_indicator) == RecordedFutureIntelligence.Common.DBotScore.SUSPICIOUS


def test_process_lookup_response_creates_cve_indicator_from_backend_payload() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "indicator": {
                        "type": "cve",
                        "id": "CVE-2025-0001",
                        "cvss": 9.8,
                        "published": "2025-01-01T00:00:00Z",
                        "modified": "2025-01-02T00:00:00Z",
                        "description": "Remote code execution",
                        "cvss_version": "3.1",
                        "cvss_score": 9.8,
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "dbot_score": {
                            "indicator": "CVE-2025-0001",
                            "indicator_type": "cve",
                            "integration_name": "Recorded Future Intelligence",
                            "score": RecordedFutureIntelligence.Common.DBotScore.BAD,
                            "malicious_description": "Score above 65",
                            "reliability": "B - Usually reliable",
                        },
                    },
                    "outputs_prefix": "RecordedFuture.CVE",
                    "raw_response": {
                        "outputs": {
                            "name": "CVE-2025-0001",
                            "portalUrl": "https://app.recordedfuture.com/portal/intelligence-card/vulnerability:CVE-2025-0001/overview?utm_source=xsoar",
                        }
                    },
                    "readable_output": "ok",
                    "outputs_key_field": "name",
                }
            ]
        }
    )

    created_indicator = cast(Any, command_results[0].indicator)
    assert created_indicator.id == "CVE-2025-0001"
    assert created_indicator.cvss == 9.8
    assert created_indicator.cvss_score == 9.8
    assert created_indicator.cvss_version == "3.1"
    assert created_indicator.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert created_indicator.published == "2025-01-01T00:00:00Z"
    assert created_indicator.modified == "2025-01-02T00:00:00Z"
    assert _get_indicator_score(indicator=created_indicator) == RecordedFutureIntelligence.Common.DBotScore.BAD
    assert (
        command_results[0].outputs["portalUrl"]
        == "https://app.recordedfuture.com/portal/intelligence-card/vulnerability:CVE-2025-0001/overview?utm_source=xsoar"
    )


def test_process_lookup_response_preserves_zero_cve_cvss_values() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "indicator": {
                        "type": "cve",
                        "id": "CVE-2025-9999",
                        "cvss": 0.0,
                        "published": "",
                        "modified": "",
                        "description": "No impact",
                        "cvss_score": 0.0,
                        "dbot_score": {
                            "indicator": "CVE-2025-9999",
                            "indicator_type": "cve",
                            "integration_name": "Recorded Future Intelligence",
                            "score": RecordedFutureIntelligence.Common.DBotScore.NONE,
                        },
                    },
                    "raw_response": {"outputs": {"name": "CVE-2025-9999"}},
                }
            ]
        }
    )

    created_indicator = cast(Any, command_results[0].indicator)
    assert created_indicator.cvss == 0.0
    assert created_indicator.cvss_score == 0.0
    assert _get_indicator_score(indicator=created_indicator) == RecordedFutureIntelligence.Common.DBotScore.NONE


def test_process_lookup_response_creates_hashless_file_indicator() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "raw_response": {"outputs": {"name": "0e5e3a6a"}},
                    "indicator": {
                        "type": "file",
                        "dbot_score": {
                            "indicator": "0e5e3a6a",
                            "indicator_type": "file",
                            "integration_name": "Recorded Future Intelligence",
                            "score": RecordedFutureIntelligence.Common.DBotScore.GOOD,
                            "message": "No Risk Observed",
                        },
                    },
                }
            ]
        }
    )

    created_indicator = cast(Any, command_results[0].indicator)
    assert created_indicator.md5 is None
    assert created_indicator.dbot_score.message == "No Risk Observed"
    assert _get_indicator_score(indicator=created_indicator) == RecordedFutureIntelligence.Common.DBotScore.GOOD


def test_process_lookup_response_supports_command_results_only_action() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "raw_response": {"outputs": {}},
                    "readable_output": "No records found",
                }
            ]
        }
    )

    assert len(command_results) == 1
    assert command_results[0].readable_output == "No records found"
    assert command_results[0].indicator is None


_DOMAIN_DBOT_SCORE = {
    "indicator": "example.com",
    "indicator_type": "domain",
    "integration_name": "Recorded Future Intelligence",
    "score": RecordedFutureIntelligence.Common.DBotScore.BAD,
}


def test_process_lookup_response_ignores_fields_unknown_to_this_pack_version() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "raw_response": {"outputs": {"name": "example.com"}},
                    "future_field": True,
                    "indicator": {
                        "type": "domain",
                        "domain": "example.com",
                        "future_field": True,
                        "dbot_score": {**_DOMAIN_DBOT_SCORE, "future_field": True},
                    },
                }
            ],
            "future_field": True,
        }
    )

    created_indicator = cast(Any, command_results[0].indicator)
    assert created_indicator.domain == "example.com"
    assert _get_indicator_score(indicator=created_indicator) == RecordedFutureIntelligence.Common.DBotScore.BAD


def test_process_lookup_response_passes_plain_command_results_fields_through() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "raw_response": {"outputs": {"name": "example.com"}},
                    "outputs_prefix": "RecordedFuture.Domain",
                    "tags": ["recorded-future"],
                    "mark_as_note": True,
                    "relationships": [{"name": "related-to"}],
                }
            ]
        }
    )

    command_result = command_results[0]
    assert command_result.outputs == {"name": "example.com"}
    assert command_result.tags == ["recorded-future"]
    assert command_result.mark_as_note is True
    # Arguments that need XSOAR objects are not passed raw.
    assert not command_result.relationships


def test_process_lookup_response_skips_indicator_of_unsupported_type() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "raw_response": {"outputs": {}},
                    "indicator": {
                        "type": "vulnerability",
                        "dbot_score": _DOMAIN_DBOT_SCORE,
                    },
                }
            ]
        }
    )

    assert len(command_results) == 1
    assert command_results[0].indicator is None


def test_process_lookup_response_raises_readable_error_for_broken_indicator() -> None:
    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Invalid domain indicator",
    ):
        RecordedFutureIntelligence._process_lookup_response(
            lookup_response={
                "result_actions": [
                    {
                        "raw_response": {"outputs": {}},
                        "indicator": {"type": "domain", "domain": "example.com"},
                    }
                ]
            }
        )


def test_test_module_command_returns_backend_error_message() -> None:
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={},
        whoami_error=Exception("HTTP 401 Unauthorized"),
    )

    with pytest.raises(RecordedFutureIntelligence.DemistoException) as error:
        RecordedFutureIntelligence.test_module_command(client=cast(RecordedFutureIntelligence.Client, stub_lookup_client))

    assert str(error.value) == "Failed due to - HTTP 401 Unauthorized"


def test_lookup_command_routes_rf_intelligence_to_intelligence_endpoint() -> None:
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={
            "result_actions": [
                {
                    "outputs_prefix": "RecordedFuture.IP",
                    "outputs_key_field": "name",
                    "readable_output": "### IP Intelligence",
                    "raw_response": {
                        "outputs": {"name": "8.8.8.8", "riskScore": 72},
                        "intelligence": {"data": {"entity": {"name": "8.8.8.8"}}},
                    },
                    "indicator": {
                        "type": "ip",
                        "ip": "8.8.8.8",
                        "asn": "AS15169",
                        "as_owner": "Google LLC",
                        "geo_country": "United States",
                        "dbot_score": {
                            "indicator": "8.8.8.8",
                            "indicator_type": "ip",
                            "integration_name": "Recorded Future Intelligence",
                            "score": RecordedFutureIntelligence.Common.DBotScore.BAD,
                            "reliability": "B - Usually reliable",
                        },
                    },
                },
            ]
        }
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, stub_lookup_client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-intelligence",
        command_args={
            "entity_name": "8.8.8.8",
            "entity_type": "ip",
            "fetch_analyst_notes": "yes",
            "fetch_links": "yes",
        },
        calling_context=None,
    )

    assert len(stub_lookup_client.captured_intelligence_payloads) == 1
    assert stub_lookup_client.captured_lookup_payloads == []
    assert len(command_results) == 1

    primary_indicator = cast(Any, command_results[0].indicator)
    assert primary_indicator.ip == "8.8.8.8"
    assert primary_indicator.asn == "AS15169"
    assert primary_indicator.as_owner == "Google LLC"
    assert primary_indicator.geo_country == "United States"
    assert _get_indicator_score(indicator=primary_indicator) == RecordedFutureIntelligence.Common.DBotScore.BAD
    assert command_results[0].outputs == {"name": "8.8.8.8", "riskScore": 72}
    assert command_results[0].raw_response["intelligence"] == {"data": {"entity": {"name": "8.8.8.8"}}}


def test_rf_intelligence_returns_no_results_entry_for_backend_404() -> None:
    command_results = RecordedFutureIntelligence.lookup_command(
        client=NotFoundLookupClient(),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-intelligence",
        command_args={"entity_name": "10.0.0.1", "entity_type": "ip"},
        calling_context=None,
    )

    assert len(command_results) == 1
    assert command_results[0].readable_output == "No results found."


def test_rf_intelligence_handles_malware_action_without_indicator() -> None:
    command_results = RecordedFutureIntelligence._process_lookup_response(
        lookup_response={
            "result_actions": [
                {
                    "outputs_prefix": "RecordedFuture.Malware",
                    "outputs_key_field": "name",
                    "readable_output": "### Malware Intelligence",
                    "raw_response": {
                        "outputs": {
                            "id": "dnscjt",
                            "name": "EmotetMost",
                            "categories": [{"id": "cat1", "name": "Trojan"}],
                        },
                        "intelligence": {"data": {"entity": {"id": "dnscjt"}}},
                    },
                }
            ]
        }
    )

    assert len(command_results) == 1
    assert command_results[0].indicator is None
    assert command_results[0].outputs_prefix == "RecordedFuture.Malware"
    assert command_results[0].outputs["name"] == "EmotetMost"


def test_lookup_command_routes_rf_links_to_links_search_endpoint() -> None:
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={
            "result_actions": [
                {
                    "outputs_prefix": "RecordedFuture.Links",
                    "outputs_key_field": "id",
                    "readable_output": "### Links search result",
                    "raw_response": {
                        "outputs": [
                            {
                                "entity": {
                                    "id": "ip:8.8.8.8",
                                    "name": "8.8.8.8",
                                    "type": "type:IpAddress",
                                },
                                "links": {
                                    "InternetDomainName": [
                                        {
                                            "id": "idn:dns.google",
                                            "name": "dns.google",
                                            "source": "technical",
                                        }
                                    ]
                                },
                            }
                        ]
                    },
                }
            ]
        }
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, stub_lookup_client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-links",
        command_args={"entity_id": "ip:8.8.8.8", "source_type": "technical"},
        calling_context=None,
    )

    assert len(stub_lookup_client.captured_links_payloads) == 1
    assert stub_lookup_client.captured_lookup_payloads == []
    assert stub_lookup_client.captured_intelligence_payloads == []
    assert len(command_results) == 1
    assert command_results[0].indicator is None
    assert command_results[0].outputs_prefix == "RecordedFuture.Links"
    assert command_results[0].outputs_key_field == "id"
    assert command_results[0].outputs[0]["entity"]["id"] == "ip:8.8.8.8"


def test_rf_links_returns_no_results_entry_for_backend_404() -> None:
    command_results = RecordedFutureIntelligence.lookup_command(
        client=NotFoundLookupClient(),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-links",
        command_args={"entity_name": "unknown", "entity_type": "Malware"},
        calling_context=None,
    )

    assert len(command_results) == 1
    assert command_results[0].readable_output == "No records found"


def test_rf_links_surfaces_bfi_not_found_message() -> None:
    client = ApiErrorLookupClient(
        status_code=404,
        response_body={"return_error": {"message": "There is no unknown of the Malware in Recorded Future."}},
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=client,
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-links",
        command_args={"entity_name": "unknown", "entity_type": "Malware"},
        calling_context=None,
    )

    assert command_results[0].readable_output == ("There is no unknown of the Malware in Recorded Future.")


def test_rf_links_uses_safe_message_for_bfi_api_errors() -> None:
    client = ApiErrorLookupClient(
        status_code=500,
        response_body={"return_error": {"message": "Failed to search links."}},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Failed to search links.",
    ):
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-links",
            command_args={"entity_id": "idn:example.com"},
            calling_context=None,
        )


def test_rf_links_does_not_expose_validation_details() -> None:
    client = ApiErrorLookupClient(
        status_code=422,
        response_body={"detail": [{"msg": "raw pydantic validation detail"}]},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Invalid rf-links arguments. Please check the command arguments.",
    ) as error:
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-links",
            command_args={"entity_id": "idn:example.com"},
            calling_context=None,
        )

    assert "raw pydantic validation detail" not in str(error.value)


def test_rf_links_does_not_treat_404_in_error_text_as_not_found() -> None:
    client = ApiErrorLookupClient(
        status_code=400,
        response_body={},
        error_message="Error in API call [400] for entity idn:404.example",
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Failed to search links.",
    ):
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-links",
            command_args={"entity_id": "idn:404.example"},
            calling_context=None,
        )


def test_lookup_command_routes_rf_detection_rules_to_detection_rules_endpoint() -> None:
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={
            "result_actions": [
                {
                    "outputs_prefix": "RecordedFuture.DetectionRules",
                    "outputs_key_field": "id",
                    "readable_output": "### Detection rule result \nRule title: Detect Cobalt Strike\n",
                    "raw_response": {
                        "outputs": [
                            {
                                "id": "doc:abc123",
                                "type": "yara",
                                "title": "Detect Cobalt Strike",
                                "description": "Detects Cobalt Strike beacon.",
                                "rules": [
                                    {
                                        "entities": [
                                            {
                                                "id": "JLHNoH",
                                                "type": "Malware",
                                                "name": "Cobalt Strike",
                                            }
                                        ],
                                        "content": "rule cobalt_strike { condition: true }",
                                        "file_name": "cobalt_strike.yar",
                                    }
                                ],
                            }
                        ]
                    },
                }
            ]
        }
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, stub_lookup_client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-detection-rules",
        command_args={"entity_id": "JLHNoH", "rule_types": "yara,sigma", "download_rule": "true"},
        calling_context=None,
    )

    assert len(stub_lookup_client.captured_detection_rules_payloads) == 1
    assert stub_lookup_client.captured_detection_rules_payloads[0]["demisto_args"]["download_rule"] == "true"
    assert stub_lookup_client.captured_lookup_payloads == []
    assert stub_lookup_client.captured_intelligence_payloads == []
    assert stub_lookup_client.captured_links_payloads == []
    assert len(command_results) == 1
    assert command_results[0].indicator is None
    assert command_results[0].outputs_prefix == "RecordedFuture.DetectionRules"
    assert command_results[0].outputs_key_field == "id"
    assert command_results[0].outputs[0]["id"] == "doc:abc123"


def test_rf_detection_rules_returns_no_results_entry_for_backend_404() -> None:
    command_results = RecordedFutureIntelligence.lookup_command(
        client=NotFoundLookupClient(),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-detection-rules",
        command_args={"entity_name": "unknown", "entity_type": "Malware"},
        calling_context=None,
    )

    assert len(command_results) == 1
    assert command_results[0].readable_output == "No records found"


def test_rf_detection_rules_surfaces_bfi_not_found_message() -> None:
    client = ApiErrorLookupClient(
        status_code=404,
        response_body={"return_error": {"message": "There is no unknown of the Malware in Recorded Future."}},
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=client,
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-detection-rules",
        command_args={"entity_name": "unknown", "entity_type": "Malware"},
        calling_context=None,
    )

    assert command_results[0].readable_output == ("There is no unknown of the Malware in Recorded Future.")


def test_rf_detection_rules_uses_safe_message_for_bfi_api_errors() -> None:
    client = ApiErrorLookupClient(
        status_code=500,
        response_body={"return_error": {"message": "Failed to search detection rules."}},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Failed to search detection rules.",
    ):
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-detection-rules",
            command_args={"entity_id": "JLHNoH"},
            calling_context=None,
        )


def test_rf_detection_rules_does_not_expose_validation_details() -> None:
    client = ApiErrorLookupClient(
        status_code=422,
        response_body={"detail": [{"msg": "raw pydantic validation detail"}]},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Invalid rf-detection-rules arguments. Please check the command arguments.",
    ) as error:
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-detection-rules",
            command_args={"entity_id": "JLHNoH"},
            calling_context=None,
        )

    assert "raw pydantic validation detail" not in str(error.value)


def test_rf_detection_rules_handles_empty_no_records_found_action_without_outputs_prefix() -> None:
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={
            "result_actions": [
                {
                    "readable_output": "No records found",
                    "raw_response": {"outputs": []},
                }
            ]
        }
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, stub_lookup_client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-detection-rules",
        command_args={"entity_id": "JLHNoH"},
        calling_context=None,
    )

    assert len(command_results) == 1
    assert command_results[0].readable_output == "No records found"
    assert command_results[0].outputs is None
    assert command_results[0].outputs_prefix is None


def test_lookup_command_routes_rf_collective_insight_to_collective_insights_endpoint() -> None:
    stub_lookup_client = _build_stub_lookup_client(
        lookup_response={
            "result_actions": [
                {
                    "outputs_prefix": "RecordedFuture.CollectiveInsight",
                    "readable_output": (
                        "### Collective Insights Detection Submitted\n"
                        "Detection for ip `8.8.8.8` was posted (status: OK)."
                    ),
                    "raw_response": {
                        "outputs": {
                            "status": "OK",
                        }
                    },
                }
            ]
        }
    )

    command_results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, stub_lookup_client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-collective-insight",
        command_args={
            "entity_type": "ip",
            "entity_name": "8.8.8.8",
            "mitre_codes": "T1059,T1071",
            "malwares": "Cobalt Strike",
        },
        calling_context=None,
    )

    assert len(stub_lookup_client.captured_collective_insights_payloads) == 1
    assert stub_lookup_client.captured_collective_insights_payloads[0]["demisto_args"]["entity_name"] == "8.8.8.8"
    assert stub_lookup_client.captured_lookup_payloads == []
    assert stub_lookup_client.captured_intelligence_payloads == []
    assert stub_lookup_client.captured_links_payloads == []
    assert stub_lookup_client.captured_detection_rules_payloads == []
    assert len(command_results) == 1
    assert command_results[0].indicator is None
    assert command_results[0].outputs_prefix == "RecordedFuture.CollectiveInsight"
    assert command_results[0].outputs == {"status": "OK"}


def test_rf_collective_insight_uses_safe_message_for_bfi_api_errors() -> None:
    client = ApiErrorLookupClient(
        status_code=500,
        response_body={"return_error": {"message": "Failed to post detection to Collective Insights."}},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Failed to post detection to Collective Insights.",
    ):
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-collective-insight",
            command_args={"entity_type": "ip", "entity_name": "8.8.8.8"},
            calling_context=None,
        )


def test_rf_collective_insight_does_not_expose_validation_details() -> None:
    client = ApiErrorLookupClient(
        status_code=422,
        response_body={"detail": [{"msg": "raw pydantic validation detail"}]},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Invalid rf-collective-insight arguments. Please check the command arguments.",
    ) as error:
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-collective-insight",
            command_args={"entity_type": "ip", "entity_name": "not-an-ip"},
            calling_context=None,
        )

    assert "raw pydantic validation detail" not in str(error.value)


def test_rf_collective_insight_raises_error_for_backend_404() -> None:
    client = ApiErrorLookupClient(
        status_code=404,
        response_body={"return_error": {"message": "Endpoint not found."}},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Endpoint not found.",
    ):
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-collective-insight",
            command_args={"entity_type": "ip", "entity_name": "8.8.8.8"},
            calling_context=None,
        )


def test_rf_lists_search_routes_to_lists_search_endpoint() -> None:
    response = {
        "result_actions": [
            {
                "outputs_prefix": "RecordedFuture.List",
                "outputs_key_field": "id",
                "outputs": [{"id": "report:abc", "name": "Test List"}],
                "readable_output": "### Lists\n",
                "raw_response": {"lists": [{"id": "report:abc"}]},
            }
        ]
    }
    client = StubLookupClient(lookup_response=response)

    results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-lists-search",
        command_args={"contains": "Test", "limit": "10"},
        calling_context=None,
    )

    assert len(client.captured_lists_search_payloads) == 1
    assert client.captured_lists_search_payloads[0]["demisto_command"] == "rf-lists-search"
    assert client.captured_lists_search_payloads[0]["demisto_args"] == {"contains": "Test", "limit": "10"}
    assert len(results) == 1
    assert results[0].outputs_prefix == "RecordedFuture.List"
    assert results[0].outputs_key_field == "id"


def test_rf_lists_entities_routes_to_lists_entities_endpoint() -> None:
    response = {
        "result_actions": [
            {
                "outputs_prefix": "RecordedFuture.List",
                "outputs_key_field": "id",
                "outputs": [{"id": "report:abc", "name": "Test List", "Entities": []}],
                "readable_output": "### Entities in Test List\n",
                "raw_response": {"lists": []},
            }
        ]
    }
    client = StubLookupClient(lookup_response=response)

    results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-lists-entities",
        command_args={"list_id": "report:abc"},
        calling_context=None,
    )

    assert len(client.captured_lists_entities_payloads) == 1
    assert client.captured_lists_entities_payloads[0]["demisto_args"] == {"list_id": "report:abc"}
    assert len(results) == 1
    assert results[0].outputs_prefix == "RecordedFuture.List"


def test_rf_lists_add_entities_routes_to_lists_add_endpoint() -> None:
    response = {
        "result_actions": [
            {
                "outputs_prefix": "RecordedFuture.List.Entities",
                "outputs_key_field": "id",
                "outputs": [{"id": "ip:8.8.8.8", "action_result": "added"}],
                "readable_output": "### Added entities\n",
                "raw_response": {"entities": []},
            }
        ]
    }
    client = StubLookupClient(lookup_response=response)
    args = {"list_id": "report:abc", "entity_ids": "ip:8.8.8.8"}

    results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-lists-add-entities",
        command_args=args,
        calling_context=None,
    )

    assert len(client.captured_lists_add_payloads) == 1
    assert client.captured_lists_add_payloads[0]["demisto_args"] == args
    assert len(results) == 1
    assert results[0].outputs_prefix == "RecordedFuture.List.Entities"


def test_rf_lists_remove_entities_routes_to_lists_remove_endpoint() -> None:
    response = {
        "result_actions": [
            {
                "outputs_prefix": "RecordedFuture.List.Entities",
                "outputs_key_field": "id",
                "outputs": [{"id": "ip:8.8.8.8", "action_result": "removed"}],
                "readable_output": "### Removed entities\n",
                "raw_response": {"entities": []},
            }
        ]
    }
    client = StubLookupClient(lookup_response=response)
    args = {"list_id": "report:abc", "entity_names": "8.8.8.8", "entity_type": "IpAddress"}

    results = RecordedFutureIntelligence.lookup_command(
        client=cast(RecordedFutureIntelligence.Client, client),
        demisto_params=DEFAULT_INTEGRATION_PARAMS,
        command="rf-lists-remove-entities",
        command_args=args,
        calling_context=None,
    )

    assert len(client.captured_lists_remove_payloads) == 1
    assert client.captured_lists_remove_payloads[0]["demisto_args"] == args
    assert len(results) == 1


def test_client_list_methods_hit_expected_v3_paths() -> None:
    captured_urls: list[str] = []

    class RecordingClient(RecordedFutureIntelligence.Client):
        def __init__(self) -> None:
            super().__init__(base_url="https://example.com", verify=True, headers={}, proxy=False)

        def _http_request(self, **kwargs):  # pyright: ignore[reportIncompatibleMethodOverride]
            captured_urls.append(kwargs["url_suffix"])
            return {"result_actions": []}

    client = RecordingClient()
    client.search_lists(lookup_payload={})
    client.lookup_list_entities(lookup_payload={})
    client.add_list_entities(lookup_payload={})
    client.remove_list_entities(lookup_payload={})

    assert captured_urls == [
        "/v3/lists/search",
        "/v3/lists/entities",
        "/v3/lists/add",
        "/v3/lists/remove",
    ]


def test_rf_lists_search_hides_422_pydantic_details() -> None:
    client = ApiErrorLookupClient(
        status_code=422,
        response_body={"detail": [{"msg": "raw pydantic validation detail"}]},
    )

    with pytest.raises(
        RecordedFutureIntelligence.DemistoException,
        match="Invalid rf-lists-search arguments. Please check the command arguments.",
    ) as error:
        RecordedFutureIntelligence.lookup_command(
            client=client,
            demisto_params=DEFAULT_INTEGRATION_PARAMS,
            command="rf-lists-search",
            command_args={"limit": "-1"},
            calling_context=None,
        )

    assert "raw pydantic validation detail" not in str(error.value)
