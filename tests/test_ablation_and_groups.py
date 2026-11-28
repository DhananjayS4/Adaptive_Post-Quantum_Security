from __future__ import annotations

import numpy as np
import pandas as pd

from adaptive_v2x_security.data import Dataset, EdgeIIoTAdapter, split_dataset
from adaptive_v2x_security.domain import DataClass, GeoZone, Interface, ResourceState
from adaptive_v2x_security.experiments.ablation import compare_policies, variant_engines
from adaptive_v2x_security.ml import train_baseline


def test_group_split_keeps_entities_in_one_partition():
    rows = 48
    groups = pd.Series([f"host-{index // 4}" for index in range(rows)])
    dataset = Dataset(
        features=pd.DataFrame({"x": range(rows)}),
        target=pd.Series([0, 1] * (rows // 2)),
        task="binary",
        target_column="y",
        groups=groups,
    )
    splits = split_dataset(dataset, groups=groups, random_state=5)
    labels = groups.astype(str)

    def names(indices: np.ndarray) -> set[str]:
        return set(labels.iloc[list(indices)].astype(str))

    train = names(splits.train.source_indices)
    validation = names(splits.validation.source_indices)
    test = names(splits.test.source_indices)
    assert train and validation and test
    assert not (train & validation or train & test or validation & test)
    assert train | validation | test == set(labels)


def test_group_column_is_kept_out_of_features(tmp_path):
    path = tmp_path / "hosts.csv"
    pd.DataFrame(
        {
            "speed": range(12),
            "ip.src_host": [f"10.0.0.{index // 3}" for index in range(12)],
            "Attack_label": [0, 1] * 6,
        }
    ).to_csv(path, index=False)
    loaded = EdgeIIoTAdapter(path, max_rows=12, group_column="ip.src_host").load()
    assert "ip.src_host" not in loaded.X.columns
    assert loaded.groups is not None
    assert loaded.groups.nunique() == 4


def test_policy_variants_change_the_decision():
    quiet = compare_policies([0.0, 0.0, 0.0, 0.0])
    adaptive = quiet["variants"]["adaptive"]["profiles"]
    without_data = quiet["variants"]["without_data"]["profiles"]
    assert adaptive.get("restricted") == 1
    assert "restricted" not in without_data
    assert quiet["variants"]["fixed_classical"]["profiles"] == {"baseline": 4}
    assert quiet["variants"]["fixed_pqc"]["profiles"] == {"restricted": 4}

    engines = variant_engines()
    low_context = ResourceState(cpu_percent=5, memory_percent=5, latency_ms=1, traffic_density=0.05)
    full = engines["adaptive"].decide(
        0.9, DataClass.PUBLIC, GeoZone.TRUSTED_INTERNAL, low_context, interface=Interface.INTERNAL_BUS,
    )
    no_threat = engines["without_threat"].decide(
        0.9, DataClass.PUBLIC, GeoZone.TRUSTED_INTERNAL, low_context, interface=Interface.INTERNAL_BUS,
    )
    no_location = engines["without_location"].decide(
        0.2, DataClass.PUBLIC, GeoZone.RESTRICTED, low_context, interface=Interface.INTERNAL_BUS,
    )
    with_location = engines["adaptive"].decide(
        0.2, DataClass.PUBLIC, GeoZone.RESTRICTED, low_context, interface=Interface.INTERNAL_BUS,
    )
    assert no_threat.risk_score < full.risk_score
    assert no_location.risk_score < with_location.risk_score

    attacks = compare_policies([0.99] * 4)
    assert attacks["variants"]["fixed_classical"]["actions"] == {"quarantine": 4}
    assert attacks["variants"]["adaptive"]["actions"] == {"quarantine": 4}


def test_single_record_assessment_matches_the_model_probability():
    frame = pd.DataFrame(
        {
            "speed": list(range(40)),
            "kind": ["alpha", "beta"] * 20,
        }
    )
    labels = pd.Series([0] * 20 + [1] * 20)
    model = train_baseline(
        frame,
        labels,
        calibrate=False,
        max_iter=20,
        min_samples_leaf=2,
        model_version="fast-v1",
    )
    record = frame.iloc[0].to_dict()
    assessment = model.assess_one(record)
    expected = model.estimator.predict_proba(model.feature_schema.prepare(record))
    positive = list(model.classes).index(model.positive_label)
    assert assessment.predicted_label == str(model.estimator.predict(model.feature_schema.prepare(record))[0])
    assert assessment.attack_probability == float(expected[0, positive])
