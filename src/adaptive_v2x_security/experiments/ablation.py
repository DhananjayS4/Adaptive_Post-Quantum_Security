"""Compare fixed profiles with the adaptive policy, one context removed at a time."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from adaptive_v2x_security.config import DEFAULT_CONFIG_DIR
from adaptive_v2x_security.domain import (
    DataClass,
    EdgeAction,
    GeoZone,
    Interface,
    LocationContext,
    PQCMode,
    ProtectionDecision,
    ResourceState,
    ThreatAssessment,
)
from adaptive_v2x_security.ml import load_model_artifact
from adaptive_v2x_security.policy import RiskEngine
from adaptive_v2x_security.security import OQSPQCProvider
from adaptive_v2x_security.simulation import CentralMonitor

from .benchmark import _security_trial
from .common import (
    dataset_path,
    json_safe,
    make_adapter,
    normalize_categorical_features,
    write_json,
)
from .comparison import adaptive_vs_send_all


_CONTEXTS = (
    (DataClass.PUBLIC, GeoZone.TRUSTED_INTERNAL, Interface.INTERNAL_BUS),
    (DataClass.INTERNAL, GeoZone.TRUSTED_EXTERNAL, Interface.BLUETOOTH),
    (DataClass.SENSITIVE, GeoZone.PUBLIC_ROAD, Interface.WIFI),
    (DataClass.SAFETY_CRITICAL, GeoZone.RESTRICTED, Interface.V2X),
)
_ACTIVE_RESOURCES = ResourceState(25.0, 40.0, 2.0, 0.3)
_IDLE_RESOURCES = ResourceState(0.0, 0.0, 0.0, 0.0)


def _context(index: int) -> tuple[DataClass, GeoZone, Interface]:
    return _CONTEXTS[index % len(_CONTEXTS)]


def _fixed_decision(
    *,
    profile_id: str,
    action: EdgeAction,
    pqc_mode: PQCMode,
    floor: int,
    risk: float,
    policy_version: str,
) -> ProtectionDecision:
    return ProtectionDecision(
        risk_score=risk,
        profile_id=profile_id,
        action=action,
        pqc_mode=pqc_mode,
        reasons=("comparison.fixed_profile",),
        policy_version=policy_version,
        security_floor=floor,
    )


def evaluate_variants(
    engine: RiskEngine,
    assessments: list[ThreatAssessment],
) -> dict[str, Any]:
    """Score the same records under each policy variant.

    Class, zone, and interface advance together, matching the replay pairing.
    Removing one input does not remove the floors of the inputs that remain.
    """
    if not assessments:
        raise ValueError("At least one assessment is required")

    def adaptive(
        *,
        threat: ThreatAssessment | float,
        data_class: DataClass,
        zone: GeoZone,
        interface: Interface,
        resources: ResourceState,
    ) -> ProtectionDecision:
        return engine.decide(
            threat,
            data_class,
            LocationContext(zone=zone, interface=interface),
            resources,
        )

    variants: dict[str, list[ProtectionDecision]] = {
        name: []
        for name in (
            "full_adaptive",
            "without_threat",
            "without_location",
            "without_data_class",
            "without_interface",
            "without_resource_pressure",
            "fixed_classical",
            "fixed_pqc",
        )
    }
    for index, assessment in enumerate(assessments):
        data_class, zone, interface = _context(index)
        variants["full_adaptive"].append(
            adaptive(
                threat=assessment,
                data_class=data_class,
                zone=zone,
                interface=interface,
                resources=_ACTIVE_RESOURCES,
            )
        )
        variants["without_threat"].append(
            adaptive(
                threat=0.0,
                data_class=data_class,
                zone=zone,
                interface=interface,
                resources=_ACTIVE_RESOURCES,
            )
        )
        variants["without_location"].append(
            adaptive(
                threat=assessment,
                data_class=data_class,
                zone=GeoZone.TRUSTED_INTERNAL,
                interface=interface,
                resources=_ACTIVE_RESOURCES,
            )
        )
        variants["without_data_class"].append(
            adaptive(
                threat=assessment,
                data_class=DataClass.PUBLIC,
                zone=zone,
                interface=interface,
                resources=_ACTIVE_RESOURCES,
            )
        )
        variants["without_interface"].append(
            adaptive(
                threat=assessment,
                data_class=data_class,
                zone=zone,
                interface=Interface.INTERNAL_BUS,
                resources=_ACTIVE_RESOURCES,
            )
        )
        variants["without_resource_pressure"].append(
            adaptive(
                threat=assessment,
                data_class=data_class,
                zone=zone,
                interface=interface,
                resources=_IDLE_RESOURCES,
            )
        )
        quarantine_at = engine._thresholds["quarantine_attack_probability"]
        classical_action = (
            EdgeAction.QUARANTINE
            if assessment.attack_probability >= quarantine_at
            else EdgeAction.PROTECT_AND_FORWARD
        )
        pqc_action = (
            EdgeAction.QUARANTINE
            if assessment.attack_probability >= quarantine_at
            else EdgeAction.ALERT_CENTRAL
        )
        variants["fixed_classical"].append(
            _fixed_decision(
                profile_id="baseline",
                action=classical_action,
                pqc_mode=PQCMode.CLASSICAL_ONLY,
                floor=0,
                risk=0.0,
                policy_version=engine.version,
            )
        )
        variants["fixed_pqc"].append(
            _fixed_decision(
                profile_id="restricted",
                action=pqc_action,
                pqc_mode=PQCMode.PQC_REQUIRED,
                floor=3,
                risk=1.0,
                policy_version=engine.version,
            )
        )

    summarized: dict[str, Any] = {}
    for name, decisions in variants.items():
        monitor = CentralMonitor(summary_every=10)
        risks: list[float] = []
        for index, decision in enumerate(decisions):
            assessment = assessments[index]
            risks.append(decision.risk_score)
            monitor.observe(
                {
                    "message": {"message_id": f"compare-{name}-{index}"},
                    "assessment": {
                        "attack_probability": assessment.attack_probability,
                        "label": assessment.predicted_label,
                    },
                    "decision": decision.as_dict(),
                },
                decision,
            )
        profiles = Counter(decision.profile_id for decision in decisions)
        actions = Counter(decision.action.value for decision in decisions)
        floors = Counter(str(decision.security_floor) for decision in decisions)
        summarized[name] = {
            "profiles": dict(profiles),
            "actions": dict(actions),
            "security_floors": dict(floors),
            "risk": {
                "min": min(risks),
                "mean": sum(risks) / len(risks),
                "max": max(risks),
            },
            "central_workload": adaptive_vs_send_all(monitor.comparison()),
        }
    return summarized


class _VariantEngine:
    """Risk engine that removes one context input before the real decision."""

    def __init__(self, engine: RiskEngine, variant: str) -> None:
        self._engine = engine
        self._variant = variant

    def decide(self, threat, data_class, location, resources=None, *, interface=None, previous_decision=None):
        if self._variant == "without_threat":
            threat = 0.0
        if self._variant == "without_location":
            location = GeoZone.TRUSTED_INTERNAL
        if self._variant == "without_data":
            data_class = DataClass.PUBLIC
        return self._engine.decide(
            threat,
            data_class,
            location,
            resources,
            interface=interface,
            previous_decision=previous_decision,
        )


def variant_engines() -> dict[str, RiskEngine | _VariantEngine]:
    engine = RiskEngine.from_yaml(DEFAULT_CONFIG_DIR / "security_policy.yaml")
    return {
        "adaptive": engine,
        "without_threat": _VariantEngine(engine, "without_threat"),
        "without_location": _VariantEngine(engine, "without_location"),
        "without_data": _VariantEngine(engine, "without_data"),
    }


def compare_policies(probabilities: list[float]) -> dict[str, Any]:
    """Score an explicit probability sequence under the paired context cycle."""
    assessments = [
        ThreatAssessment(
            attack_probability=float(probability),
            predicted_label="1" if float(probability) >= 0.5 else "0",
            model_version="compare",
        )
        for probability in probabilities
    ]
    engine = RiskEngine.from_yaml(DEFAULT_CONFIG_DIR / "security_policy.yaml")
    variants = evaluate_variants(engine, assessments)
    renamed = {
        "adaptive": variants["full_adaptive"],
        "without_threat": variants["without_threat"],
        "without_location": variants["without_location"],
        "without_data": variants["without_data_class"],
        "without_interface": variants["without_interface"],
        "without_resource_pressure": variants["without_resource_pressure"],
        "fixed_classical": variants["fixed_classical"],
        "fixed_pqc": variants["fixed_pqc"],
    }
    return {"variants": renamed}


def run_comparison(
    *,
    artifact_dir: str | Path,
    dataset: str | None,
    path: str | Path | None,
    max_records: int,
    iterations: int,
    random_state: int,
    payload_bytes: int,
    output: str | Path,
) -> dict[str, Any]:
    model = load_model_artifact(artifact_dir)
    selected_dataset = dataset or str(model.metadata.get("dataset", "edge-iiot"))
    if selected_dataset not in {"edge-iiot", "veremi"}:
        raise ValueError("Model metadata does not identify a supported dataset")
    source = dataset_path(
        selected_dataset, path or model.metadata.get("dataset_source")
    )
    loaded = normalize_categorical_features(
        make_adapter(
            selected_dataset,
            source,
            task=model.task,
            max_rows=max_records,
            random_state=random_state,
            target_column=model.metadata.get("target_column"),
        ).load()
    )
    records = [json_safe(row.to_dict()) for _, row in loaded.X.iterrows()]
    if not records:
        raise ValueError("No comparison records were loaded")
    selected = [records[index % len(records)] for index in range(iterations)]
    model.assess_one(selected[0])
    assessments = model.assess(selected)
    engine = RiskEngine.from_yaml(DEFAULT_CONFIG_DIR / "security_policy.yaml")
    availability = OQSPQCProvider.availability()
    payload = b"x" * payload_bytes
    classical = _security_trial(
        iterations=iterations,
        payload=payload,
        pqc_mode=PQCMode.CLASSICAL_ONLY,
    )
    pqc_trial = None
    if availability.available:
        pqc_trial = _security_trial(
            iterations=iterations,
            payload=payload,
            pqc_mode=PQCMode.PQC_REQUIRED,
        )
    result = {
        "command": "compare",
        "model_version": model.model_version,
        "dataset": selected_dataset,
        "source": source,
        "iterations": iterations,
        "context_pairing": [
            {
                "data_class": data_class.value,
                "zone": zone.value,
                "interface": interface.value,
            }
            for data_class, zone, interface in _CONTEXTS
        ],
        "variants": evaluate_variants(engine, assessments),
        "security_classical": classical,
        "security_pqc": pqc_trial,
        "pqc": {
            "available": availability.available,
            "kem_algorithm": availability.kem_algorithm,
            "signature_algorithm": availability.signature_algorithm,
            "reason": availability.reason,
            "measured": pqc_trial is not None,
            "synthetic_pqc_used": False,
        },
        "notes": [
            "Group columns and identifiers are not model features.",
            "Removing one context input leaves the floors of the remaining inputs in force.",
            "fixed_pqc selects the restricted profile. Without liboqs that profile fails closed at send time.",
            "This comparison pairs data class, zone, and interface. It is not a factorial experiment.",
        ],
    }
    write_json(output, result)
    return result
