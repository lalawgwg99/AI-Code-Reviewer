"""
Static Code Analyzer - Analyzes code for style, syntax, and common issues.
"""

import ast
import re
from typing import Dict, List, Optional, Any
from collections import defaultdict

from ..core.models import (
    CodeIssue, Location, SeverityLevel, IssueCategory
)


class StaticAnalyzer:
    """
    Static code analyzer for multiple programming languages.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.rules = self._init_rules()

    def _init_rules(self) -> Dict[str, List[Dict]]:
        """Initialize detection rules for different languages."""
        return {
            'python': self._python_rules(),
            'javascript': self._javascript_rules(),
            'typescript': self._javascript_rules(),
            'java': self._java_rules(),
            'go': self._go_rules(),
            'generic': self._generic_rules()
        }

    def _python_rules(self) -> List[Dict]:
        """Python-specific detection rules."""
        return [
            # Style issues
            {
                'id': 'PYLINT001',
                'category': IssueCategory.STYLE,
                'severity': SeverityLevel.INFO,
                'pattern': r'^\s{0,3}\t',  # Tabs instead of spaces
                'message': 'Use spaces for indentation instead of tabs',
                'title': 'Tabs used for indentation'
            },
            {
                'id': 'PYLINT002',
                'category': IssueCategory.STYLE,
                'severity': SeverityLevel.LOW,
                'pattern': r'^\s{0,3}trailing whitespace',
                'message': 'Remove trailing whitespace',
                'title': 'Trailing whitespace detected'
            },
            {
                'id': 'PYLINT003',
                'category': IssueCategory.STYLE,
                'severity': SeverityLevel.INFO,
                'pattern': r'^\s*#.*$',
                'message': 'Consider adding docstring to module',
                'title': 'Missing module docstring',
                'check': 'docstring'
            },
            # Best practice issues
            {
                'id': 'BPP001',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.HIGH,
                'pattern': r'eval\s*\(',
                'message': 'Use of eval() is dangerous and should be avoided',
                'title': 'Dangerous eval() usage'
            },
            {
                'id': 'BPP002',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.HIGH,
                'pattern': r'exec\s*\(',
                'message': 'Use of exec() is dangerous and should be avoided',
                'title': 'Dangerous exec() usage'
            },
            {
                'id': 'BPP003',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'from\s+\w+\s+import\s+\*',
                'message': 'Wildcard imports should be avoided',
                'title': 'Wildcard import detected'
            },
            {
                'id': 'BPP004',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'print\s*\(',
                'message': 'Debug print statement found. Consider using logging module',
                'title': 'Print statement in code'
            },
            # Bug risks
            {
                'id': 'BUG001',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'\bNone\b\s*(==|!=)\s*\w+',
                'message': 'Use "is" or "is not" for None comparisons',
                'title': 'Incorrect None comparison'
            },
            {
                'id': 'BUG002',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'==\s*(True|False)',
                'message': 'Use "is" or "is not" for boolean comparisons',
                'title': 'Incorrect boolean comparison'
            },
            {
                'id': 'BUG003',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'except\s*:',
                'message': 'Bare except clause should be specific',
                'title': 'Bare except clause'
            },
            {
                'id': 'BUG004',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'self\.\w+\s*=\s*None.*(?:\n.*)*.*self\.\w+',
                'multiline': True,
                'message': 'Consider using __slots__ to define instance attributes',
                'title': 'Dynamic attribute assignment'
            },
            # Performance issues
            {
                'id': 'PERF001',
                'category': IssueCategory.PERFORMANCE,
                'severity': SeverityLevel.LOW,
                'pattern': r'\+ \w+ \+ \w+ \+ \w+',
                'message': 'Consider using string join or f-string for concatenation',
                'title': 'Inefficient string concatenation'
            },
            {
                'id': 'PERF002',
                'category': IssueCategory.PERFORMANCE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'for\s+\w+\s+in\s+.*\.keys\(\):',
                'message': 'Iterating over dict.keys() directly is slower',
                'title': 'Unnecessary dict.keys() call'
            }
        ]

    def _javascript_rules(self) -> List[Dict]:
        """JavaScript/TypeScript detection rules."""
        return [
            # Security issues
            {
                'id': 'JS001',
                'category': IssueCategory.SECURITY,
                'severity': SeverityLevel.HIGH,
                'pattern': r'innerHTML\s*=',
                'message': 'Avoid using innerHTML to prevent XSS attacks',
                'title': 'Potential XSS vulnerability'
            },
            {
                'id': 'JS002',
                'category': IssueCategory.SECURITY,
                'severity': SeverityLevel.HIGH,
                'pattern': r'eval\s*\(',
                'message': 'Use of eval() is a security risk',
                'title': 'Dangerous eval() usage'
            },
            {
                'id': 'JS003',
                'category': IssueCategory.SECURITY,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'localStorage\.|sessionStorage\.',
                'message': 'Sensitive data should not be stored in localStorage',
                'title': 'Potential sensitive data storage'
            },
            # Best practices
            {
                'id': 'JS101',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'var\s+\w+',
                'message': 'Use "let" or "const" instead of "var"',
                'title': 'Deprecated var keyword'
            },
            {
                'id': 'JS102',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.LOW,
                'pattern': r'==(?!=)',
                'message': 'Use strict equality (===) instead of ==',
                'title': 'Non-strict equality comparison'
            },
            {
                'id': 'JS103',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'console\.log\s*\(',
                'message': 'Remove console.log statements before production',
                'title': 'Debug console.log found'
            },
            # Style issues
            {
                'id': 'JS201',
                'category': IssueCategory.STYLE,
                'severity': SeverityLevel.INFO,
                'pattern': r';\s*$',
                'message': 'Missing semicolon at end of statement',
                'title': 'Missing semicolon'
            },
            # Bug risks
            {
                'id': 'JS301',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'new\s+Array\(',
                'message': 'Use array literal [] instead of new Array()',
                'title': 'Unnecessary Array constructor'
            },
            {
                'id': 'JS302',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'\+\s*[\'"]',
                'message': 'Check for unintended string concatenation',
                'title': 'Potential type coercion issue'
            }
        ]

    def _java_rules(self) -> List[Dict]:
        """Java-specific detection rules."""
        return [
            {
                'id': 'JAVA001',
                'category': IssueCategory.SECURITY,
                'severity': SeverityLevel.HIGH,
                'pattern': r'System\.out\.print',
                'message': 'Use a logging framework instead of System.out',
                'title': 'System.out usage'
            },
            {
                'id': 'JAVA002',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'catch\s*\(\s*Exception\s+\w+\s*\)',
                'message': 'Catch specific exceptions instead of generic Exception',
                'title': 'Generic exception caught'
            },
            {
                'id': 'JAVA003',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'String\s+\w+\s*=.*\+',
                'message': 'Use StringBuilder for string concatenation in loops',
                'title': 'Inefficient string concatenation'
            }
        ]

    def _go_rules(self) -> List[Dict]:
        """Go-specific detection rules."""
        return [
            {
                'id': 'GO001',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'fmt\.Print',
                'message': 'Use structured logging instead of fmt.Print',
                'title': 'Print statement usage'
            },
            {
                'id': 'GO002',
                'category': IssueCategory.BUG_RISK,
                'severity': SeverityLevel.HIGH,
                'pattern': r'panic\s*\(',
                'message': 'Panic should be used sparingly and recovered',
                'title': 'Panic usage detected'
            }
        ]

    def _generic_rules(self) -> List[Dict]:
        """Generic rules applicable to all languages."""
        return [
            {
                'id': 'GEN001',
                'category': IssueCategory.CODE_SMELL,
                'severity': SeverityLevel.LOW,
                'pattern': r'TODO|FIXME|HACK|XXX',
                'message': 'Unresolved TODO/FIXME comment found',
                'title': 'Unresolved TODO comment'
            },
            {
                'id': 'GEN002',
                'category': IssueCategory.STYLE,
                'severity': SeverityLevel.INFO,
                'pattern': r'//\s*ignore:|:nolint:',
                'message': 'Linter suppression comment found',
                'title': 'Linter suppression'
            },
            {
                'id': 'GEN003',
                'category': IssueCategory.BEST_PRACTICE,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'\bpassword\b|\bsecret\b|\bapi[_-]?key\b',
                'message': 'Potential hardcoded credential detected',
                'title': 'Hardcoded credential'
            }
        ]

    def analyze(
        self,
        content: str,
        file_path: str,
        language: str
    ) -> List[CodeIssue]:
        """
        Analyze source code for issues.

        Args:
            content: Source code content
            file_path: Path to the file
            language: Programming language

        Returns:
            List of detected issues
        """
        issues = []

        # Get language-specific rules
        rules = self.rules.get(language, []) + self.rules.get('generic', [])

        # Pattern-based detection
        issues.extend(self._pattern_analysis(content, file_path, rules))

        # Language-specific AST analysis
        if language == 'python':
            issues.extend(self._python_ast_analysis(content, file_path))

        return issues

    def _pattern_analysis(
        self,
        content: str,
        file_path: str,
        rules: List[Dict]
    ) -> List[CodeIssue]:
        """Analyze content using pattern matching rules."""
        issues = []
        lines = content.split('\n')

        for rule in rules:
            pattern = rule.get('pattern', '')
            is_multiline = rule.get('multiline', False)

            if not pattern:
                continue

            try:
                flags = re.MULTILINE
                if is_multiline:
                    flags |= re.DOTALL

                matches = re.finditer(pattern, content, flags)

                for match in matches:
                    # Calculate line number
                    line_num = content[:match.start()].count('\n') + 1

                    issue = CodeIssue(
                        id=f"{rule['id']}-{len(issues) + 1}",
                        category=rule['category'],
                        severity=rule['severity'],
                        title=rule['title'],
                        description=rule['message'],
                        location=Location(
                            file=file_path,
                            line_start=line_num,
                            line_end=line_num,
                            column_start=match.start() - content[:match.start()].rfind('\n'),
                            column_end=match.end() - content[:match.start()].rfind('\n')
                        ),
                        rule_id=rule['id'],
                        code_snippet=self._get_snippet(lines, line_num),
                        language=self._get_language_from_path(file_path)
                    )
                    issues.append(issue)

            except re.error as e:
                print(f"Regex error in rule {rule['id']}: {e}")

        return issues

    def _python_ast_analysis(self, content: str, file_path: str) -> List[CodeIssue]:
        """Analyze Python code using AST."""
        issues = []

        try:
            tree = ast.parse(content)

            for node in ast.walk(tree):
                # Check for long functions
                if isinstance(node, ast.FunctionDef):
                    func_lines = node.end_lineno - node.lineno + 1
                    if func_lines > 50:
                        issues.append(CodeIssue(
                            id=f"PY001-{node.lineno}",
                            category=IssueCategory.MAINTAINABILITY,
                            severity=SeverityLevel.MEDIUM,
                            title='Long function detected',
                            description=f'Function "{node.name}" has {func_lines} lines. Consider splitting it.',
                            location=Location(
                                file=file_path,
                                line_start=node.lineno,
                                line_end=node.end_lineno
                            ),
                            rule_id='PY001',
                            suggestion='Break down into smaller, focused functions'
                        ))

                # Check for complex comprehensions
                if isinstance(node, (ast.ListComp, ast.DictComp, ast.SetComp)):
                    if len(node.generators) > 2:
                        issues.append(CodeIssue(
                            id=f"PY002-{node.lineno}",
                            category=IssueCategory.MAINTAINABILITY,
                            severity=SeverityLevel.LOW,
                            title='Complex comprehension',
                            description='Nested comprehension with multiple conditions',
                            location=Location(
                                file=file_path,
                                line_start=node.lineno,
                                line_end=node.end_lineno if hasattr(node, 'end_lineno') else node.lineno
                            ),
                            rule_id='PY002'
                        ))

                # Check for empty except blocks
                if isinstance(node, ast.ExceptHandler):
                    if not node.body or (len(node.body) == 1 and isinstance(node.body[0], ast.Pass)):
                        issues.append(CodeIssue(
                            id=f"PY003-{node.lineno}",
                            category=IssueCategory.BUG_RISK,
                            severity=SeverityLevel.HIGH,
                            title='Empty except block',
                            description='Except block has no error handling logic',
                            location=Location(
                                file=file_path,
                                line_start=node.lineno,
                                line_end=node.end_lineno if hasattr(node, 'end_lineno') else node.lineno
                            ),
                            rule_id='PY003',
                            suggestion='Add error logging or handling'
                        ))

                # Check for unused variables
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    # This is a simplified check - full analysis would require symbol table
                    pass

        except SyntaxError as e:
            issues.append(CodeIssue(
                id=f"SYNTAX-{e.lineno or 0}",
                category=IssueCategory.BUG_RISK,
                severity=SeverityLevel.CRITICAL,
                title='Syntax error',
                description=str(e),
                location=Location(
                    file=file_path,
                    line_start=e.lineno or 0,
                    line_end=e.lineno or 0
                ),
                rule_id='SYNTAX'
            ))

        return issues

    def _get_snippet(self, lines: List[str], line_num: int, context: int = 2) -> str:
        """Get code snippet around the issue."""
        start = max(0, line_num - context - 1)
        end = min(len(lines), line_num + context)
        return '\n'.join(f"{i + 1:4d}: {lines[i]}" for i in range(start, end))

    def _get_language_from_path(self, file_path: str) -> str:
        """Determine language from file extension."""
        ext_map = {
            '.py': 'python',
            '.js': 'javascript',
            '.ts': 'typescript',
            '.jsx': 'javascript',
            '.tsx': 'typescript',
            '.java': 'java',
            '.go': 'go',
            '.rb': 'ruby',
            '.php': 'php',
            '.c': 'c',
            '.cpp': 'cpp',
            '.cs': 'csharp',
            '.rs': 'rust',
            '.swift': 'swift',
            '.kt': 'kotlin'
        }
        import os
        _, ext = os.path.splitext(file_path)
        return ext_map.get(ext.lower(), 'unknown')

    def get_analyzer_info(self) -> Dict[str, Any]:
        """Get information about the analyzer."""
        total_rules = sum(len(rules) for rules in self.rules.values())
        return {
            'name': 'Static Code Analyzer',
            'version': '1.0.0',
            'supported_languages': list(self.rules.keys()),
            'total_rules': total_rules,
            'rules_by_language': {lang: len(rules) for lang, rules in self.rules.items()}
        }
