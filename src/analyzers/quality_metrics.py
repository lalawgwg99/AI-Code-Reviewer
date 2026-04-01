"""
Quality Metrics Analyzer - Calculates code quality metrics.
"""

import ast
import re
from typing import Dict, Any, List, Optional
from collections import Counter

from ..core.models import QualityMetrics


class QualityAnalyzer:
    """
    Analyzer for calculating code quality metrics.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}

    def calculate_metrics(self, files: Dict[str, str]) -> Dict[str, QualityMetrics]:
        """
        Calculate quality metrics for all files.

        Args:
            files: Dictionary mapping file paths to content

        Returns:
            Dictionary mapping file paths to quality metrics
        """
        results = {}

        for file_path, content in files.items():
            try:
                if file_path.endswith('.py'):
                    results[file_path] = self._analyze_python(file_path, content)
                elif file_path.endswith(('.js', '.ts', '.jsx', '.tsx')):
                    results[file_path] = self._analyze_javascript(file_path, content)
                else:
                    results[file_path] = self._analyze_generic(file_path, content)
            except Exception as e:
                print(f"Error calculating metrics for {file_path}: {e}")
                results[file_path] = QualityMetrics()

        return results

    def _analyze_python(self, file_path: str, content: str) -> QualityMetrics:
        """Analyze Python file for quality metrics."""
        metrics = QualityMetrics()

        try:
            # Parse AST
            tree = ast.parse(content)

            # Count lines
            lines = content.split('\n')
            metrics.lines_of_code = len([l for l in lines if l.strip() and not l.strip().startswith('#')])
            metrics.comment_lines = len([l for l in lines if l.strip().startswith('#')])
            metrics.blank_lines = len([l for l in lines if not l.strip()])

            # Calculate cyclomatic complexity
            metrics.cyclomatic_complexity = self._calculate_cyclomatic_complexity(tree)

            # Calculate cognitive complexity
            metrics.cognitive_complexity = self._calculate_cognitive_complexity(tree)

            # Calculate maintainability index
            metrics.maintainability_index = self._calculate_maintainability_index(
                metrics.cyclomatic_complexity,
                metrics.lines_of_code,
                metrics.comment_lines
            )

            # Calculate Halstead metrics
            halstead = self._calculate_halstead_metrics(tree)
            metrics.halstead_volume = halstead['volume']

            # Count duplicates
            metrics.duplicate_lines = self._count_duplicate_lines(content)

        except Exception as e:
            print(f"Python analysis error for {file_path}: {e}")

        return metrics

    def _analyze_javascript(self, file_path: str, content: str) -> QualityMetrics:
        """Analyze JavaScript/TypeScript file for quality metrics."""
        metrics = QualityMetrics()

        try:
            lines = content.split('\n')
            metrics.lines_of_code = len([l for l in lines if l.strip() and not l.strip().startswith('//')])
            metrics.comment_lines = len([l for l in lines if l.strip().startswith('//') or '/*' in l])
            metrics.blank_lines = len([l for l in lines if not l.strip()])

            # Estimate complexity (simplified for JS)
            function_count = len(re.findall(r'function\s+\w+|const\s+\w+\s*=\s*(?:async\s*)?\(|=>', content))
            if_count = len(re.findall(r'\bif\s*\(', content))
            loop_count = len(re.findall(r'\b(for|while|do)\s*\(', content))

            metrics.cyclomatic_complexity = 1 + if_count + loop_count + function_count

            # Maintainability estimate
            metrics.maintainability_index = self._calculate_maintainability_index(
                metrics.cyclomatic_complexity,
                metrics.lines_of_code,
                metrics.comment_lines
            )

            metrics.duplicate_lines = self._count_duplicate_lines(content)

        except Exception as e:
            print(f"JavaScript analysis error for {file_path}: {e}")

        return metrics

    def _analyze_generic(self, file_path: str, content: str) -> QualityMetrics:
        """Analyze generic file for basic metrics."""
        metrics = QualityMetrics()

        lines = content.split('\n')
        metrics.lines_of_code = len([l for l in lines if l.strip()])
        metrics.blank_lines = len([l for l in lines if not l.strip()])

        return metrics

    def _calculate_cyclomatic_complexity(self, tree: ast.AST) -> float:
        """
        Calculate cyclomatic complexity from AST.
        CC = E - N + 2P where:
        E = edges, N = nodes, P = connected components
        Simplified: 1 + (number of decision points)
        """
        complexity = 1
        decision_points = ['If', 'For', 'While', 'ExceptHandler', 'With', 'Assert', 'Comprehension']

        for node in ast.walk(tree):
            if any(isinstance(node, getattr(ast, dp)) for dp in decision_points if hasattr(ast, dp)):
                complexity += 1

            # Handle boolean operators
            if isinstance(node, ast.BoolOp):
                complexity += len(node.values) - 1

        return float(complexity)

    def _calculate_cognitive_complexity(self, tree: ast.AST) -> float:
        """
        Calculate cognitive complexity (simplified).
        Based on nesting depth and structural patterns.
        """
        complexity = 0

        class CognitiveComplexityVisitor(ast.NodeVisitor):
            def __init__(self):
                self.depth = 0
                self.total = 0

            def visit_FunctionDef(self, node):
                self.depth += 1
                self.total += self.depth
                self.generic_visit(node)
                self.depth -= 1

            def visit_If(self, node):
                self.depth += 1
                self.total += self.depth
                self.generic_visit(node)
                self.depth -= 1

            def visit_For(self, node):
                self.depth += 1
                self.total += self.depth
                self.generic_visit(node)
                self.depth -= 1

            def visit_While(self, node):
                self.depth += 1
                self.total += self.depth
                self.generic_visit(node)
                self.depth -= 1

            def visit_Try(self, node):
                self.depth += 1
                self.total += self.depth
                self.generic_visit(node)
                self.depth -= 1

        visitor = CognitiveComplexityVisitor()
        visitor.visit(tree)

        return float(visitor.total)

    def _calculate_maintainability_index(
        self,
        cyclomatic_complexity: float,
        lines_of_code: int,
        comment_lines: int
    ) -> float:
        """
        Calculate maintainability index (0-100).
        MI = 171 - 5.2 * ln(V) - 0.23 * CC - 16.2 * ln(LOC) + 50 * sin(sqrt(2.46 * CM))

        Simplified version:
        MI = 171 - 5.2 * ln(V) - 0.23 * CC - 16.2 * ln(LOC)
        where V = Halstead Volume, CC = Cyclomatic Complexity, LOC = Lines of Code
        """
        if lines_of_code <= 0:
            return 100.0

        import math

        # Simplified formula
        mi = 171 - 5.2 * math.log(max(lines_of_code, 1)) - 0.23 * cyclomatic_complexity - 16.2 * math.log(max(lines_of_code, 1))

        # Add comment factor (0-16 points)
        comment_factor = min(comment_lines / max(lines_of_code, 1) * 100, 16)
        mi += comment_factor

        # Scale to 0-100
        mi = max(0, min(100, mi * 0.1))

        return round(mi, 2)

    def _calculate_halstead_metrics(self, tree: ast.AST) -> Dict[str, float]:
        """
        Calculate basic Halstead metrics.
        """
        operators = []
        operands = []

        for node in ast.walk(tree):
            if isinstance(node, ast.operator):
                operators.append(type(node).__name__)
            elif isinstance(node, ast.Name):
                operands.append(node.id)
            elif isinstance(node, ast.Constant):
                operands.append(str(node.value))

        unique_operators = len(set(operators))
        unique_operands = len(set(operands))
        total_operators = len(operators)
        total_operands = len(operands)

        # Volume = N * log2(n)
        n = total_operators + total_operands
        n_unique = unique_operators + unique_operands

        if n_unique > 0:
            volume = n * (n_unique ** 0.5)  # Simplified
        else:
            volume = 0.0

        return {
            'volume': round(volume, 2),
            'unique_operators': unique_operators,
            'unique_operands': unique_operands,
            'total_operators': total_operators,
            'total_operands': total_operands
        }

    def _count_duplicate_lines(self, content: str) -> int:
        """Count number of duplicate lines."""
        lines = [l.strip() for l in content.split('\n') if l.strip()]
        duplicates = len(lines) - len(set(lines))
        return duplicates

    def get_quality_rating(self, metrics: QualityMetrics) -> str:
        """
        Get quality rating based on metrics.
        """
        score = metrics.maintainability_index

        if score >= 80:
            return "A - Excellent"
        elif score >= 70:
            return "B - Good"
        elif score >= 60:
            return "C - Average"
        elif score >= 40:
            return "D - Below Average"
        else:
            return "F - Poor"

    def get_complexity_rating(self, complexity: float) -> str:
        """
        Get complexity rating based on cyclomatic complexity.
        """
        if complexity <= 10:
            return "Low - Easy to maintain"
        elif complexity <= 20:
            return "Moderate - Manageable"
        elif complexity <= 50:
            return "High - Complex, consider refactoring"
        else:
            return "Very High - Should be refactored"
