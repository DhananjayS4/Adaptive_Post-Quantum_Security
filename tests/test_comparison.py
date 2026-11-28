from adaptive_v2x_security.domain import ThreatAssessment
from adaptive_v2x_security.experiments.ablation import evaluate_variants
from adaptive_v2x_security.policy import RiskEngine


def test_removing_the_threat_score_does_not_remove_the_interface_floor(policy_path):
    engine = RiskEngine.from_yaml(policy_path)
    assessments = [
        ThreatAssessment(0.99, "1", "test", 0.1),
        ThreatAssessment(0.10, "0", "test", 0.1),
        ThreatAssessment(0.50, "1", "test", 0.1),
        ThreatAssessment(0.20, "0", "test", 0.1),
    ]
    variants = evaluate_variants(engine, assessments)

    assert variants["full_adaptive"]["actions"]["quarantine"] == 1
    assert variants["without_threat"]["actions"].get("quarantine", 0) == 0
    assert variants["without_threat"]["profiles"]["hybrid"] >= 1
    assert variants["full_adaptive"]["profiles"]["restricted"] == 1
    assert variants["fixed_classical"]["profiles"] == {"baseline": 4}
    assert variants["fixed_pqc"]["profiles"] == {"restricted": 4}
    assert variants["fixed_classical"]["central_workload"]["adaptive"]["messages"] < 4
    assert variants["fixed_pqc"]["central_workload"]["adaptive"]["messages"] == 4
