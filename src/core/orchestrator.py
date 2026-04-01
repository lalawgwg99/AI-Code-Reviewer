"""
Code Review Orchestrator - Main engine that coordinates all analysis components.
Inspired by Claw Code's runtime orchestration patterns.
"""

import uuid
import time
from datetime import datetime
from typing import List, Dict, Optional, Any, Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from .models import (
    ReviewResult, ReviewStatus, RepositoryConfig, FileAnalysis,
    CodeIssue, SeverityLevel, IssueCategory
)
from .analyzers.static_analyzer import StaticAnalyzer
from .analyzers.security_scanner import SecurityScanner
from .analyzers.quality_metrics import QualityAnalyzer
from .integrations.ai_reviewer import AIReviewer
from .integrations.git_client import GitClient


class ProgressCallback:
    """Callback interface for progress reporting."""

    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback
        self.current_progress = 0.0
        self.stage = ""
        self.message = ""

    def update(self, progress: float, stage: str = "", message: str = ""):
        self.current_progress = progress
        if stage:
            self.stage = stage
        if message:
            self.message = message
        if self.callback:
            self.callback({
                "progress": progress,
                "stage": stage,
                "message": message
            })


class CodeReviewOrchestrator:
    """
    Main orchestrator for code review operations.
    Coordinates all analyzers and integrations.
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.static_analyzer = StaticAnalyzer(config.get("static_analysis", {}))
        self.security_scanner = SecurityScanner(config.get("security", {}))
        self.quality_analyzer = QualityAnalyzer(config.get("quality", {}))
        self.ai_reviewer = AIReviewer(config.get("ai", {}))
        self.git_client = GitClient(config.get("git", {}))
        self.max_workers = config.get("max_workers", 4)

    def create_review(
        self,
        repository_url: str,
        branch: str = "main",
        provider: str = "local",
        token: Optional[str] = None,
        files: Optional[List[str]] = None,
        progress_callback: Optional[Callable] = None
    ) -> ReviewResult:
        """
        Create and execute a complete code review.

        Args:
            repository_url: URL or path to the repository
            branch: Branch to review
            provider: Git provider type (github, gitlab, local)
            token: Optional authentication token
            files: Optional list of specific files to review
            progress_callback: Optional callback for progress updates

        Returns:
            Complete review results
        """
        progress = ProgressCallback(progress_callback)

        # Initialize review result
        review_id = str(uuid.uuid4())
        result = ReviewResult(
            id=review_id,
            repository=repository_url,
            branch=branch,
            commit_sha="",
            status=ReviewStatus.IN_PROGRESS,
            created_at=datetime.now()
        )

        start_time = time.time()

        try:
            # Stage 1: Fetch repository (0-10%)
            progress.update(0.0, "Fetching Repository", "Connecting to repository...")
            files_content = self._fetch_files(repository_url, branch, provider, token)

            if not files_content:
                result.status = ReviewStatus.FAILED
                result.summary = {"error": "No files found to analyze"}
                return result

            progress.update(10.0, "Fetching Repository", f"Fetched {len(files_content)} files")

            # Stage 2: Static Analysis (10-40%)
            progress.update(15.0, "Static Analysis", "Analyzing code structure...")
            all_issues = []
            file_analyses = []
            total_files = len(files_content)

            # Process files in parallel
            processed = 0
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                futures = {
                    executor.submit(
                        self._analyze_single_file,
                        file_path,
                        content
                    ): file_path
                    for file_path, content in files_content.items()
                }

                for future in as_completed(futures):
                    file_path = futures[future]
                    try:
                        analysis = future.result()
                        if analysis:
                            file_analyses.append(analysis)
                            all_issues.extend(analysis.issues)
                        processed += 1
                        progress.update(
                            15.0 + (processed / total_files) * 25.0,
                            "Static Analysis",
                            f"Analyzed {processed}/{total_files} files"
                        )
                    except Exception as e:
                        print(f"Error analyzing {file_path}: {e}")

            result.files = file_analyses

            progress.update(40.0, "Static Analysis", f"Found {len(all_issues)} issues")

            # Stage 3: Security Scan (40-60%)
            progress.update(40.0, "Security Scan", "Scanning for vulnerabilities...")
            security_issues = self.security_scanner.scan_files(files_content)
            all_issues.extend(security_issues)

            for issue in security_issues:
                self._add_issue_to_file(file_analyses, issue)

            progress.update(60.0, "Security Scan", f"Found {len(security_issues)} security issues")

            # Stage 4: Quality Metrics (60-70%)
            progress.update(60.0, "Quality Metrics", "Calculating quality metrics...")
            quality_metrics = self.quality_analyzer.calculate_metrics(files_content)

            for analysis in file_analyses:
                if analysis.file_path in quality_metrics:
                    analysis.metrics = quality_metrics[analysis.file_path]

            progress.update(70.0, "Quality Metrics", "Quality metrics calculated")

            # Stage 5: AI Review (70-90%)
            progress.update(70.0, "AI Analysis", "Generating AI-powered suggestions...")

            # Prepare context for AI
            context = {
                "files": [(f.file_path, f.issues) for f in file_analyses],
                "quality_metrics": {f.file_path: f.metrics for f in file_analyses}
            }

            ai_suggestions = self.ai_reviewer.generate_suggestions(
                files_content,
                context
            )

            # Add AI suggestions to files
            for suggestion in ai_suggestions:
                for analysis in file_analyses:
                    if analysis.file_path in suggestion.get("affected_files", []):
                        from .models import AIReviewSuggestion
                        analysis.ai_suggestions.append(
                            AIReviewSuggestion(
                                id=str(uuid.uuid4()),
                                type=suggestion.get("type", "improvement"),
                                title=suggestion.get("title", ""),
                                content=suggestion.get("content", ""),
                                affected_files=suggestion.get("affected_files", []),
                                confidence=suggestion.get("confidence", 0.8)
                            )
                        )

            progress.update(90.0, "AI Analysis", f"Generated {len(ai_suggestions)} AI suggestions")

            # Stage 6: Finalize results (90-100%)
            progress.update(95.0, "Finalizing", "Aggregating results...")

            result.files = file_analyses
            result.total_issues = len(all_issues)
            result.issues_by_severity = self._count_by_severity(all_issues)
            result.issues_by_category = self._count_by_category(all_issues)
            result.overall_quality_score = self._calculate_quality_score(result)
            result.status = ReviewStatus.COMPLETED
            result.completed_at = datetime.now()
            result.duration_seconds = time.time() - start_time

            # Generate summary
            result.summary = {
                "total_files_reviewed": len(file_analyses),
                "total_issues": len(all_issues),
                "critical_issues": result.issues_by_severity.get("critical", 0),
                "security_issues": result.issues_by_category.get("security", 0),
                "quality_score": result.overall_quality_score,
                "recommendation": self._generate_recommendation(result)
            }

            progress.update(100.0, "Completed", "Review completed successfully")

        except Exception as e:
            result.status = ReviewStatus.FAILED
            result.summary = {"error": str(e)}
            progress.update(0.0, "Failed", f"Review failed: {str(e)}")

        return result

    def _fetch_files(
        self,
        repository_url: str,
        branch: str,
        provider: str,
        token: Optional[str]
    ) -> Dict[str, str]:
        """Fetch files from repository."""
        if provider == "local":
            return self.git_client.fetch_local_files(repository_url)
        elif provider == "github":
            return self.git_client.fetch_github_files(repository_url, branch, token)
        elif provider == "gitlab":
            return self.git_client.fetch_gitlab_files(repository_url, branch, token)
        else:
            raise ValueError(f"Unsupported provider: {provider}")

    def _analyze_single_file(self, file_path: str, content: str) -> Optional[FileAnalysis]:
        """Analyze a single file with all analyzers."""
        try:
            language = self._detect_language(file_path)

            analysis = FileAnalysis(
                file_path=file_path,
                language=language
            )

            # Static analysis
            issues = self.static_analyzer.analyze(content, file_path, language)
            analysis.issues = issues
            analysis.violations_count = {
                "critical": len([i for i in issues if i.severity == SeverityLevel.CRITICAL]),
                "high": len([i for i in issues if i.severity == SeverityLevel.HIGH]),
                "medium": len([i for i in issues if i.severity == SeverityLevel.MEDIUM]),
                "low": len([i for i in issues if i.severity == SeverityLevel.LOW])
            }

            return analysis

        except Exception as e:
            print(f"Error in file analysis for {file_path}: {e}")
            return None

    def _detect_language(self, file_path: str) -> str:
        """Detect programming language from file extension."""
        ext_map = {
            ".py": "python",
            ".js": "javascript",
            ".ts": "typescript",
            ".jsx": "javascript",
            ".tsx": "typescript",
            ".java": "java",
            ".go": "go",
            ".rs": "rust",
            ".rb": "ruby",
            ".php": "php",
            ".c": "c",
            ".cpp": "cpp",
            ".h": "c",
            ".hpp": "cpp",
            ".cs": "csharp",
            ".swift": "swift",
            ".kt": "kotlin",
            ".scala": "scala"
        }

        import os
        _, ext = os.path.splitext(file_path)
        return ext_map.get(ext.lower(), "unknown")

    def _count_by_severity(self, issues: List[CodeIssue]) -> Dict[str, int]:
        """Count issues by severity level."""
        counts = {}
        for issue in issues:
            severity = issue.severity.value
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def _count_by_category(self, issues: List[CodeIssue]) -> Dict[str, int]:
        """Count issues by category."""
        counts = {}
        for issue in issues:
            category = issue.category.value
            counts[category] = counts.get(category, 0) + 1
        return counts

    def _calculate_quality_score(self, result: ReviewResult) -> float:
        """Calculate overall quality score (0-100)."""
        # Base score
        score = 100.0

        # Deduct for critical issues (10 points each)
        score -= result.issues_by_severity.get("critical", 0) * 10

        # Deduct for high issues (5 points each)
        score -= result.issues_by_severity.get("high", 0) * 5

        # Deduct for medium issues (2 points each)
        score -= result.issues_by_severity.get("medium", 0) * 2

        # Deduct for low issues (0.5 points each)
        score -= result.issues_by_severity.get("low", 0) * 0.5

        # Factor in maintainability index if available
        maintainability_scores = []
        for analysis in result.files:
            if analysis.metrics.maintainability_index:
                maintainability_scores.append(analysis.metrics.maintainability_index)

        if maintainability_scores:
            avg_maintainability = sum(maintainability_scores) / len(maintainability_scores)
            score = (score + avg_maintainability) / 2

        return max(0.0, min(100.0, score))

    def _add_issue_to_file(self, file_analyses: List[FileAnalysis], issue: CodeIssue):
        """Add an issue to the appropriate file analysis."""
        for analysis in file_analyses:
            if analysis.file_path == issue.location.file:
                analysis.issues.append(issue)
                break

    def _generate_recommendation(self, result: ReviewResult) -> str:
        """Generate a recommendation based on review results."""
        critical = result.issues_by_severity.get("critical", 0)
        high = result.issues_by_severity.get("high", 0)
        security = result.issues_by_category.get("security", 0)

        if critical > 0:
            return f"IMMEDIATE ACTION REQUIRED: Found {critical} critical issues that must be addressed before merging."
        elif security > 0:
            return f"SECURITY WARNING: Found {security} security issues. Please review and fix before deployment."
        elif high > 0:
            return f"REVIEW NEEDED: Found {high} high-severity issues. Consider addressing before merge."
        elif result.overall_quality_score >= 80:
            return "APPROVED: Code quality is good. Ready for merge."
        elif result.overall_quality_score >= 60:
            return "CONDITIONAL APPROVAL: Code is acceptable but consider addressing medium/low issues."
        else:
            return "REVISION NEEDED: Multiple issues detected. Please address before merge."

    def get_supported_languages(self) -> List[str]:
        """Get list of supported programming languages."""
        return [
            "python", "javascript", "typescript", "java", "go",
            "rust", "ruby", "php", "c", "cpp", "csharp",
            "swift", "kotlin", "scala"
        ]

    def get_analyzer_stats(self) -> Dict[str, Any]:
        """Get statistics about the analyzers."""
        return {
            "static_analyzer": {
                "enabled": True,
                "rules_count": len(self.static_analyzer.rules)
            },
            "security_scanner": {
                "enabled": True,
                "checks_count": len(self.security_scanner.security_checks)
            },
            "quality_analyzer": {
                "enabled": True,
                "metrics_count": 8
            },
            "ai_reviewer": {
                "enabled": self.ai_reviewer.is_enabled(),
                "model": self.ai_reviewer.model if self.ai_reviewer.is_enabled() else None
            }
        }
