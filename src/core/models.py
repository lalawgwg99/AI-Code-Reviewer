"""
Core models and data structures for the Code Review Tool.
Based on Claw Code's model patterns, adapted for Python.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from datetime import datetime
from enum import Enum
import json


class SeverityLevel(Enum):
    """Issue severity classification."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IssueCategory(Enum):
    """Categories of code issues."""
    SECURITY = "security"
    STYLE = "style"
    PERFORMANCE = "performance"
    BEST_PRACTICE = "best_practice"
    BUG_RISK = "bug_risk"
    MAINTAINABILITY = "maintainability"
    CODE_SMELL = "code_smell"


class ReviewStatus(Enum):
    """Status of a code review."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class Location:
    """Code location information."""
    file: str
    line_start: int
    line_end: int
    column_start: int = 0
    column_end: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "column_start": self.column_start,
            "column_end": self.column_end
        }


@dataclass
class CodeIssue:
    """Represents a single code issue found during analysis."""
    id: str
    category: IssueCategory
    severity: SeverityLevel
    title: str
    description: str
    location: Location
    rule_id: str
    suggestion: Optional[str] = None
    code_snippet: Optional[str] = None
    language: str = "python"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "location": self.location.to_dict(),
            "rule_id": self.rule_id,
            "suggestion": self.suggestion,
            "code_snippet": self.code_snippet,
            "language": self.language,
            "metadata": self.metadata
        }


@dataclass
class QualityMetrics:
    """Code quality metrics."""
    cyclomatic_complexity: float = 0.0
    halstead_volume: float = 0.0
    maintainability_index: float = 100.0
    lines_of_code: int = 0
    comment_lines: int = 0
    blank_lines: int = 0
    duplicate_lines: int = 0
    cognitive_complexity: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cyclomatic_complexity": self.cyclomatic_complexity,
            "halstead_volume": self.halstead_volume,
            "maintainability_index": self.maintainability_index,
            "lines_of_code": self.lines_of_code,
            "comment_lines": self.comment_lines,
            "blank_lines": self.blank_lines,
            "duplicate_lines": self.duplicate_lines,
            "cognitive_complexity": self.cognitive_complexity
        }


@dataclass
class AIReviewSuggestion:
    """AI-generated review suggestion."""
    id: str
    type: str  # "improvement", "explanation", "question", "praise"
    title: str
    content: str
    affected_files: List[str]
    confidence: float = 0.0
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "title": self.title,
            "content": self.content,
            "affected_files": self.affected_files,
            "confidence": self.confidence,
            "references": self.references
        }


@dataclass
class FileAnalysis:
    """Analysis results for a single file."""
    file_path: str
    language: str
    issues: List[CodeIssue] = field(default_factory=list)
    metrics: QualityMetrics = field(default_factory=QualityMetrics)
    ai_suggestions: List[AIReviewSuggestion] = field(default_factory=list)
    violations_count: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "issues": [issue.to_dict() for issue in self.issues],
            "metrics": self.metrics.to_dict(),
            "ai_suggestions": [sug.to_dict() for sug in self.ai_suggestions],
            "violations_count": self.violations_count
        }


@dataclass
class ReviewResult:
    """Complete review result for a repository/PR."""
    id: str
    repository: str
    branch: str
    commit_sha: str
    status: ReviewStatus
    created_at: datetime
    completed_at: Optional[datetime] = None
    files: List[FileAnalysis] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    total_issues: int = 0
    issues_by_severity: Dict[str, int] = field(default_factory=dict)
    issues_by_category: Dict[str, int] = field(default_factory=dict)
    overall_quality_score: float = 0.0
    duration_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "repository": self.repository,
            "branch": self.branch,
            "commit_sha": self.commit_sha,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "files": [f.to_dict() for f in self.files],
            "summary": self.summary,
            "total_issues": self.total_issues,
            "issues_by_severity": self.issues_by_severity,
            "issues_by_category": self.issues_by_category,
            "overall_quality_score": self.overall_quality_score,
            "duration_seconds": self.duration_seconds
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)


@dataclass
class RepositoryConfig:
    """Configuration for a repository to review."""
    name: str
    url: str
    provider: str  # "github", "gitlab", "local"
    branch: str = "main"
    token: Optional[str] = None
    languages: List[str] = field(default_factory=list)
    exclude_patterns: List[str] = field(default_factory=lambda: ["node_modules", "__pycache__", ".git"])
    include_patterns: List[str] = field(default_factory=lambda: ["*.py", "*.js", "*.ts", "*.java", "*.go"])
    max_file_size: int = 1000000  # 1MB

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "url": self.url,
            "provider": self.provider,
            "branch": self.branch,
            "languages": self.languages,
            "exclude_patterns": self.exclude_patterns,
            "include_patterns": self.include_patterns,
            "max_file_size": self.max_file_size
        }


@dataclass
class ReviewSession:
    """Session state for tracking review progress."""
    id: str
    config: RepositoryConfig
    result: ReviewResult
    progress: float = 0.0
    current_file: Optional[str] = None
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "config": self.config.to_dict(),
            "result": self.result.to_dict(),
            "progress": self.progress,
            "current_file": self.current_file,
            "error_message": self.error_message
        }
