from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from .base import Dataset


@dataclass(frozen=True, slots=True)
class DataPartition:
    X: pd.DataFrame
    y: pd.Series
    source_indices: np.ndarray


@dataclass(frozen=True, slots=True)
class DatasetSplits:
    train: DataPartition
    validation: DataPartition
    test: DataPartition


def _can_stratify(y: pd.Series, partitions: int = 2) -> bool:
    counts = y.value_counts(dropna=False)
    return len(counts) > 1 and bool((counts >= partitions).all())


def split_dataset(
    dataset: Dataset,
    *,
    validation_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
    stratify: bool = True,
    groups: pd.Series | None = None,
) -> DatasetSplits:
    """Create disjoint train/validation/test partitions.

    Preprocessing is deliberately absent here; callers fit it only with the
    returned training partition. Passing `groups` keeps each group in one partition.
    """
    if groups is not None:
        return split_by_group(
            dataset,
            column=str(groups.name or "group"),
            groups=groups,
            validation_size=validation_size,
            test_size=test_size,
            random_state=random_state,
        )
    if not 0 < validation_size < 1 or not 0 < test_size < 1:
        raise ValueError("validation_size and test_size must be between 0 and 1")
    if validation_size + test_size >= 1:
        raise ValueError("validation_size + test_size must be less than 1")
    if len(dataset.y) < 3:
        raise ValueError("At least three rows are required for a three-way split")

    indices = np.arange(len(dataset.y))
    validation_rows = max(1, int(round(len(indices) * validation_size)))
    test_rows = max(1, int(round(len(indices) * test_size)))
    holdout_rows = validation_rows + test_rows
    if holdout_rows >= len(indices):
        raise ValueError("Split ratios leave no rows for training")
    class_count = dataset.y.nunique(dropna=False)
    first_stratify = (
        dataset.y
        if (
            stratify
            and _can_stratify(dataset.y)
            and holdout_rows >= class_count
            and len(indices) - holdout_rows >= class_count
        )
        else None
    )
    train_idx, holdout_idx = train_test_split(
        indices,
        test_size=holdout_rows,
        random_state=random_state,
        shuffle=True,
        stratify=first_stratify,
    )

    holdout_y = dataset.y.iloc[holdout_idx]
    holdout_class_count = holdout_y.nunique(dropna=False)
    second_stratify = (
        holdout_y
        if (
            stratify
            and _can_stratify(holdout_y)
            and validation_rows >= holdout_class_count
            and test_rows >= holdout_class_count
        )
        else None
    )
    validation_idx, test_idx = train_test_split(
        holdout_idx,
        test_size=test_rows,
        random_state=random_state,
        shuffle=True,
        stratify=second_stratify,
    )

    def partition(selected: np.ndarray) -> DataPartition:
        return DataPartition(
            X=dataset.X.iloc[selected].reset_index(drop=True),
            y=dataset.y.iloc[selected].reset_index(drop=True),
            source_indices=np.asarray(selected),
        )

    return DatasetSplits(
        train=partition(train_idx),
        validation=partition(validation_idx),
        test=partition(test_idx),
    )


def split_by_group(
    dataset: Dataset,
    column: str,
    *,
    groups: pd.Series | None = None,
    validation_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
) -> DatasetSplits:
    """Hold out whole groups so related rows cannot fall on both sides of a split.

    `frame.time` is the capture clock and `ip.src_host` is a source address.
    Neither is a vehicle identifier, and neither is used as a model feature.
    """
    if not 0 < validation_size < 1 or not 0 < test_size < 1:
        raise ValueError("validation_size and test_size must be between 0 and 1")
    if validation_size + test_size >= 1:
        raise ValueError("validation_size + test_size must be less than 1")
    if groups is not None:
        keys = groups.astype("string").fillna("<missing>")
        if len(keys) != len(dataset.y):
            raise ValueError("groups must have the same length as the dataset")
    elif isinstance(dataset.groups, pd.Series):
        keys = dataset.groups.astype("string").fillna("<missing>")
    elif dataset.groups is not None and column in dataset.groups.columns:
        keys = dataset.groups[column].astype("string").fillna("<missing>")
    else:
        available = [] if dataset.groups is None else list(getattr(dataset.groups, "columns", []))
        raise ValueError(
            f"Group column {column!r} is not available. "
            f"Available group columns: {available or 'none'}."
        )
    keys = keys.reset_index(drop=True)
    counts = keys.value_counts()
    if len(counts) < 3:
        raise ValueError(
            f"Group column {column!r} has {len(counts)} distinct values. "
            "A train, validation, and test holdout needs at least 3 groups."
        )

    rng = np.random.default_rng(random_state)
    items = [(str(group), int(size)) for group, size in counts.items()]
    rng.shuffle(items)
    items.sort(key=lambda item: -item[1])
    groups = [group for group, _size in items]
    total = int(len(keys))
    test_target = max(1, int(round(total * test_size)))
    validation_target = max(1, int(round(total * validation_size)))
    train_target = total - test_target - validation_target
    assigned: dict[str, list[object]] = {"test": [], "validation": [], "train": []}
    filled = {"test": 0, "validation": 0, "train": 0}
    targets = {
        "train": train_target,
        "validation": validation_target,
        "test": test_target,
    }

    for group in groups:
        size = int(counts[group])
        deficits = {name: targets[name] - filled[name] for name in targets}
        choice = max(deficits, key=deficits.get)
        if deficits[choice] <= 0:
            choice = "train"
        assigned[choice].append(group)
        filled[choice] += size

    if not assigned["train"] or not assigned["validation"] or not assigned["test"]:
        raise ValueError(
            f"Group column {column!r} could not fill three non-empty partitions"
        )

    def indices_for(selected: list[object]) -> np.ndarray:
        return np.flatnonzero(keys.isin(selected).to_numpy())

    def partition(selected: list[object]) -> DataPartition:
        rows = indices_for(selected)
        return DataPartition(
            X=dataset.X.iloc[rows].reset_index(drop=True),
            y=dataset.y.iloc[rows].reset_index(drop=True),
            source_indices=rows,
        )

    return DatasetSplits(
        train=partition(assigned["train"]),
        validation=partition(assigned["validation"]),
        test=partition(assigned["test"]),
    )


def split_by_time(
    dataset: Dataset,
    column: str = "frame.time",
    *,
    validation_size: float = 0.15,
    test_size: float = 0.15,
) -> DatasetSplits:
    """Hold out the latest capture times. Exact timestamps are not groups.

    Edge-IIoTset `frame.time` is nearly unique, so grouping on the raw value
    would behave like a row split. Ordering the clock and cutting the tail
    keeps earlier traffic out of the test partition.
    """
    if not 0 < validation_size < 1 or not 0 < test_size < 1:
        raise ValueError("validation_size and test_size must be between 0 and 1")
    if validation_size + test_size >= 1:
        raise ValueError("validation_size + test_size must be less than 1")
    if dataset.groups is None or not hasattr(dataset.groups, "columns") or column not in dataset.groups.columns:
        raise ValueError(f"Time column {column!r} is not available for a chronological holdout")

    parsed = pd.to_datetime(
        dataset.groups[column].astype("string").str.strip(),
        errors="coerce",
        format="%Y %H:%M:%S.%f",
    )
    if int(parsed.notna().sum()) < 3:
        raise ValueError(f"Time column {column!r} does not contain an ordered clock")
    order = np.argsort(parsed.fillna(pd.Timestamp.min).to_numpy(), kind="mergesort")
    total = len(order)
    test_rows = max(1, int(round(total * test_size)))
    validation_rows = max(1, int(round(total * validation_size)))
    train_rows = total - test_rows - validation_rows
    if train_rows < 1:
        raise ValueError("Time split leaves no training rows")
    slices = {
        "train": order[:train_rows],
        "validation": order[train_rows : train_rows + validation_rows],
        "test": order[train_rows + validation_rows :],
    }

    def partition(selected: np.ndarray) -> DataPartition:
        return DataPartition(
            X=dataset.X.iloc[selected].reset_index(drop=True),
            y=dataset.y.iloc[selected].reset_index(drop=True),
            source_indices=np.asarray(selected),
        )

    return DatasetSplits(
        train=partition(slices["train"]),
        validation=partition(slices["validation"]),
        test=partition(slices["test"]),
    )
