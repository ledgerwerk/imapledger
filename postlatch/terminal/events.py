"""Typed request payloads used by terminal effects."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..mail_service import MessageDetail, MessagePage
from ..mailbox import FolderInfo
from ..routing_models import RoutingPlan
from ..routing_models import RuleSet as RoutingRuleSet
from .state import MessageRef

if TYPE_CHECKING:
    from ..image_analysis import ImageAnalysisReport, ImageSkip
    from ..routing_action_service import RoutingActionReceipt


@dataclass(frozen=True, slots=True)
class MessageOpenRequest:
    ref: MessageRef


@dataclass(frozen=True, slots=True)
class FolderPageRequest:
    folder: str
    limit: int
    offset: int
    sort: str


@dataclass(frozen=True, slots=True)
class MessageOpened:
    ref: MessageRef
    detail: MessageDetail


@dataclass(frozen=True, slots=True)
class FolderPageLoaded:
    page: MessagePage


@dataclass(frozen=True, slots=True)
class FolderListLoaded:
    folders: tuple[FolderInfo, ...]


@dataclass(frozen=True, slots=True)
class EvaluationRequest:
    ref: MessageRef
    detail: MessageDetail


@dataclass(frozen=True, slots=True)
class EvaluationOutcome:
    ref: MessageRef
    plan: RoutingPlan
    matcher_origins: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class ApplyRequest:
    ref: MessageRef
    plan: RoutingPlan
    uidvalidity: int
    allow_delete: bool = False


@dataclass(frozen=True, slots=True)
class ApplyOutcome:
    ref: MessageRef
    receipt: RoutingActionReceipt


@dataclass(frozen=True, slots=True)
class ImageAnalysisRequest:
    ref: MessageRef
    detail: MessageDetail
    remote: bool = False


@dataclass(frozen=True, slots=True)
class ImageAnalysisOutcome:
    ref: MessageRef
    report: ImageAnalysisReport
    images_loaded: int | None = None
    fetch_skips: tuple[ImageSkip, ...] = ()


@dataclass(frozen=True, slots=True)
class RuleMutationRequest:
    operation: str
    rule_id: str | None = None
    matcher_id: str | None = None
    replacement: object | None = None
    suppress: bool = False
    offset: int = 0


@dataclass(frozen=True, slots=True)
class RuleMutationOutcome:
    rules: RoutingRuleSet
    changed_rule_id: str | None
    detail: str


@dataclass(frozen=True, slots=True)
class RuleTestRequest:
    ref: MessageRef
    detail: MessageDetail
    rule_id: str
    rules: RoutingRuleSet


@dataclass(frozen=True, slots=True)
class RuleTestOutcome:
    ref: MessageRef
    plan: RoutingPlan


@dataclass(frozen=True, slots=True)
class RuleLearningRequest:
    ref: MessageRef
    detail: MessageDetail
    rule_id: str
    rules: RoutingRuleSet


@dataclass(frozen=True, slots=True)
class RuleLearningOutcome:
    ref: MessageRef
    preview: object


@dataclass(frozen=True, slots=True)
class RuleLearningSaveRequest:
    ref: MessageRef
    preview: object


@dataclass(frozen=True, slots=True)
class RuleLearningSaveOutcome:
    ref: MessageRef
    rules: RoutingRuleSet
    changed_rule_id: str
    detail: str


@dataclass(frozen=True, slots=True)
class RuleMigrationOutcome:
    preview: object


@dataclass(frozen=True, slots=True)
class RuleMigrationApplyRequest:
    preview: object
    allow_delete: bool = False


@dataclass(frozen=True, slots=True)
class RuleMigrationApplyOutcome:
    rules: RoutingRuleSet
    detail: str


@dataclass(frozen=True, slots=True)
class RuleHistoryRequest:
    rule_id: str


@dataclass(frozen=True, slots=True)
class RuleHistoryOutcome:
    rule_id: str
    records: tuple[object, ...]


@dataclass(frozen=True, slots=True)
class RuleDiscoverySuggestionsRequest:
    rule_id: str | None = None


@dataclass(frozen=True, slots=True)
class RuleDiscoverySuggestionsOutcome:
    rule_id: str | None
    suggestions: tuple[object, ...]


@dataclass(frozen=True, slots=True)
class RuleDiscoveryReviewRequest:
    operation: str
    proposal_id: str


@dataclass(frozen=True, slots=True)
class RuleDiscoveryReviewOutcome:
    operation: str
    proposal_id: str
    rules: RoutingRuleSet | None
    detail: str


@dataclass(frozen=True, slots=True)
class RuleRunEffectRequest:
    request_id: str
    request: object
    rules: RoutingRuleSet
    job_id: str | None = None
    cancel_event: object | None = None


@dataclass(frozen=True, slots=True)
class RuleRunPreflightOutcome:
    request_id: str
    destinations: tuple[str, ...]
    requires_delete: bool
    summary: tuple[str, ...]
    blocked_detail: str | None = None


@dataclass(frozen=True, slots=True)
class RuleRunExecutionOutcome:
    job_id: str
    result: object


@dataclass(frozen=True, slots=True)
class JobProgressBatch:
    job_id: str
    rows: tuple[object, ...]
    progress: tuple[tuple[str, object], ...]


@dataclass(frozen=True, slots=True)
class ProgressRunsOutcome:
    runs: tuple[object, ...]
    database_path: str


@dataclass(frozen=True, slots=True)
class ProgressPageRequest:
    run_id: str
    offset: int
    errors: bool = False


@dataclass(frozen=True, slots=True)
class ProgressInspectOutcome:
    run_id: str
    offset: int
    limit: int
    total: int
    results: tuple[object, ...]

    @property
    def has_previous(self) -> bool:
        return self.offset > 0

    @property
    def has_next(self) -> bool:
        return self.offset + len(self.results) < self.total


@dataclass(frozen=True, slots=True)
class ProgressErrorsOutcome:
    run_id: str
    offset: int
    limit: int
    total: int
    errors: tuple[object, ...]

    @property
    def has_previous(self) -> bool:
        return self.offset > 0

    @property
    def has_next(self) -> bool:
        return self.offset + len(self.errors) < self.total


@dataclass(frozen=True, slots=True)
class ProgressResetOutcome:
    folder: str
    deleted: int


@dataclass(frozen=True, slots=True)
class ClearLearningSuppressionRequest:
    rule_id: str
    classification_fingerprint: str
    candidate_fingerprint: str
