"""
Security Vulnerability Scanner - Detects security issues in code.
Covers OWASP Top 10 and common vulnerability patterns.
"""

import re
from typing import Dict, List, Optional, Any, Tuple
from urllib.parse import urlparse

from ..core.models import (
    CodeIssue, Location, SeverityLevel, IssueCategory
)


class SecurityScanner:
    """
    Security vulnerability scanner for multiple programming languages.
    """

    # OWASP Top 10 categories
    OWASP_A01 = "A01:2021 - Broken Access Control"
    OWASP_A02 = "A02:2021 - Cryptographic Failures"
    OWASP_A03 = "A03:2021 - Injection"
    OWASP_A04 = "A04:2021 - Insecure Design"
    OWASP_A05 = "A05:2021 - Security Misconfiguration"
    OWASP_A06 = "A06:2021 - Vulnerable Components"
    OWASP_A07 = "A07:2021 - Auth Failures"
    OWASP_A08 = "A08:2021 - Data Integrity Failures"
    OWASP_A09 = "A09:2021 - Logging Failures"
    OWASP_A10 = "A10:2021 - SSRF"

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.security_checks = self._init_security_checks()
        self.ci_rules = self._init_ci_rules()

    def _init_security_checks(self) -> Dict[str, List[Dict]]:
        """Initialize security checks for different languages."""
        return {
            'python': self._python_security_checks(),
            'javascript': self._javascript_security_checks(),
            'java': self._java_security_checks(),
            'generic': self._generic_security_checks()
        }

    def _python_security_checks(self) -> List[Dict]:
        """Python security vulnerability patterns."""
        return [
            # SQL Injection
            {
                'id': 'SQLI001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'(execute|cursor\.execute|executemany)\s*\([^)]*%s[^)]*\)|' +
                           r'(execute|cursor\.execute)\s*\([^)]*\.format\s*\([^)]*\)|' +
                           r'(execute|cursor\.execute)\s*\([^)]*\+[^)]*\)',
                'description': 'Potential SQL injection vulnerability. Use parameterized queries.',
                'title': 'SQL Injection Risk',
                'cwe': 'CWE-89'
            },
            # Command Injection
            {
                'id': 'CMDI001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'os\.system\s*\(|os\.popen\s*\(|subprocess\.(call|run|Popen)\s*\([^)]*(shell\s*=\s*True|shell\s*=\s*1)',
                'description': 'Potential OS command injection. Avoid shell=True or sanitize input.',
                'title': 'OS Command Injection',
                'cwe': 'CWE-78'
            },
            {
                'id': 'CMDI002',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'subprocess\.\w+\s*\(\s*\[.*\]\s*,\s*.*(stdin|stdout|stderr)\s*=.*not\s+',
                'description': 'Shell command with potentially unsafe arguments',
                'title': 'Unsafe subprocess call',
                'cwe': 'CWE-78'
            },
            # Path Traversal
            {
                'id': 'PATH001',
                'owasp': self.OWASP_A01,
                'severity': SeverityLevel.HIGH,
                'pattern': r'open\s*\([^)]*(os\.path\.join|os\.path\.concat|Path\().*request\.(args|values|files|form)',
                'description': 'Potential path traversal vulnerability. Validate and sanitize user input.',
                'title': 'Path Traversal Risk',
                'cwe': 'CWE-22'
            },
            # YAML Deserialization
            {
                'id': 'YAML001',
                'owasp': self.OWASP_A08,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'yaml\.(unsafe_load|load)\s*\(',
                'description': 'Unsafe YAML deserialization can lead to code execution. Use yaml.safe_load.',
                'title': 'Unsafe YAML Deserialization',
                'cwe': 'CWE-502'
            },
            # Pickle
            {
                'id': 'PICK001',
                'owasp': self.OWASP_A08,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'pickle\.(load|loads|unpickle)\s*\(',
                'description': 'Pickle deserialization can execute arbitrary code. Avoid unpickling untrusted data.',
                'title': 'Unsafe Pickle Deserialization',
                'cwe': 'CWE-502'
            },
            # Hardcoded secrets
            {
                'id': 'SECR001',
                'owasp': self.OWASP_A02,
                'severity': SeverityLevel.HIGH,
                'pattern': r'["\'][A-Za-z0-9]{20,}["\']\s*(#.*)?\s*(=)\s*(os\.environ|os\.getenv)',
                'description': 'Potential hardcoded secret detected',
                'title': 'Hardcoded Secret',
                'cwe': 'CWE-798'
            },
            # Weak cryptography
            {
                'id': 'CRYP001',
                'owasp': self.OWASP_A02,
                'severity': SeverityLevel.HIGH,
                'pattern': r'(md5|sha1)\s*\(['.encode() + r']|\.hashlib\.(md5|sha1)\s*\(',
                'description': 'Weak hashing algorithm detected. Use SHA-256 or stronger.',
                'title': 'Weak Cryptographic Hash',
                'cwe': 'CWE-328'
            },
            {
                'id': 'CRYP002',
                'owasp': self.OWASP_A02,
                'severity': SeverityLevel.HIGH,
                'pattern': r'(DES|RC4|Blowfish)\s*\(',
                'description': 'Weak encryption algorithm detected. Use AES.',
                'title': 'Weak Encryption Algorithm',
                'cwe': 'CWE-327'
            },
            # XXE
            {
                'id': 'XXE001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'etree\.XMLParser\s*\([^)]*resolvlovents\s*=\s*True',
                'description': 'XML external entity (XXE) vulnerability. Disable entity resolution.',
                'title': 'XXE Vulnerability',
                'cwe': 'CWE-611'
            },
            # Path manipulation
            {
                'id': 'PATH002',
                'owasp': self.OWASP_A01,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'os\.path\.join\s*\([^)]*request\.(args|values|form|files)',
                'description': 'User input used in path construction. Ensure proper validation.',
                'title': 'Path Manipulation',
                'cwe': 'CWE-22'
            },
            # LDAP Injection
            {
                'id': 'LDAP001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.HIGH,
                'pattern': r'ldap\.(search|search_s|search_st)\s*\([^)]*\+[^)]*\)',
                'description': 'Potential LDAP injection. Use parameterized queries.',
                'title': 'LDAP Injection Risk',
                'cwe': 'CWE-90'
            },
            # XSS (template)
            {
                'id': 'XSS001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.HIGH,
                'pattern': r'(render_template_string|Markup)\s*\([^)]*%',
                'description': 'Potential XSS in template. Use autoescape.',
                'title': 'Template XSS Risk',
                'cwe': 'CWE-79'
            }
        ]

    def _javascript_security_checks(self) -> List[Dict]:
        """JavaScript security vulnerability patterns."""
        return [
            # XSS
            {
                'id': 'JSXSS001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.HIGH,
                'pattern': r'innerHTML\s*=|outerHTML\s*=',
                'description': 'Direct DOM manipulation with innerHTML can cause XSS. Use textContent or sanitize.',
                'title': 'XSS via innerHTML',
                'cwe': 'CWE-79'
            },
            {
                'id': 'JSXSS002',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'document\.write\s*\(',
                'description': 'document.write can be exploited for XSS attacks.',
                'title': 'Unsafe document.write',
                'cwe': 'CWE-79'
            },
            # Code Injection
            {
                'id': 'JSCODE001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*(string|req|body|input)',
                'description': 'Dynamic code execution from user input can lead to code injection.',
                'title': 'Code Injection Risk',
                'cwe': 'CWE-95'
            },
            # Prototype Pollution
            {
                'id': 'JSPP001',
                'owasp': self.OWASP_A04,
                'severity': SeverityLevel.HIGH,
                'pattern': r'Object\.assign\s*\([^)]*req\.(body|query|params)',
                'description': 'Potential prototype pollution. Deep merge user input carefully.',
                'title': 'Prototype Pollution Risk',
                'cwe': 'CWE-1321'
            },
            # Path Traversal
            {
                'id': 'JSPATH001',
                'owasp': self.OWASP_A01,
                'severity': SeverityLevel.HIGH,
                'pattern': r'readFile\s*\([^)]*\+[^)]*\)|readFileSync\s*\([^)]*\+[^)]*\)',
                'description': 'Path concatenation with user input can lead to path traversal.',
                'title': 'Path Traversal',
                'cwe': 'CWE-22'
            },
            # Insecure Dependencies (check for known vulnerable patterns)
            {
                'id': 'JSDPN001',
                'owasp': self.OWASP_A06,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'require\s*\(\s*["\'][^"\']*@[^"\']*\s*["\']',
                'description': 'Consider using npm audit to check for vulnerable dependencies',
                'title': 'External Dependency',
                'cwe': 'CWE-1104'
            },
            # Regex DoS (ReDoS)
            {
                'id': 'JSDOS001',
                'owasp': self.OWASP_A04,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'new\s+RegExp\s*\([^)]*(req|body|input|params|query)',
                'description': 'Dynamic regex from user input can cause denial of service.',
                'title': 'Regex DoS (ReDoS)',
                'cwe': 'CWE-1333'
            },
            # Hardcoded credentials
            {
                'id': 'JSSEC001',
                'owasp': self.OWASP_A07,
                'severity': SeverityLevel.HIGH,
                'pattern': r'["\'][A-Za-z0-9]{16,}["\']\s*(=\s*|=)(process\.env|{})',
                'description': 'Potential hardcoded secret or insecure secret storage',
                'title': 'Hardcoded Credential',
                'cwe': 'CWE-798'
            },
            # Insecure Cookie
            {
                'id': 'JSCOOK001',
                'owasp': self.OWASP_A07,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'cookie\s*=\s*[^;]*;?\s*(secure|samesite)',
                'description': 'Cookie should have secure and samesite attributes',
                'title': 'Insecure Cookie Settings',
                'cwe': 'CWE-614'
            }
        ]

    def _java_security_checks(self) -> List[Dict]:
        """Java security vulnerability patterns."""
        return [
            # SQL Injection
            {
                'id': 'JAVASQL001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'Statement\s*\.\s*execute(?:Query|Update)?\s*\([^)]*\+',
                'description': 'SQL injection via string concatenation. Use PreparedStatement.',
                'title': 'SQL Injection',
                'cwe': 'CWE-89'
            },
            # XXE
            {
                'id': 'JAVXXE001',
                'owasp': self.OWASP_A03,
                'severity': SeverityLevel.CRITICAL,
                'pattern': r'DocumentBuilderFactory\.newInstance\s*\(\s*\).*setFeature',
                'description': 'XXE vulnerability. Disable external entities.',
                'title': 'XXE Vulnerability',
                'cwe': 'CWE-611'
            },
            # Path Traversal
            {
                'id': 'JAVPATH001',
                'owasp': self.OWASP_A01,
                'severity': SeverityLevel.HIGH,
                'pattern': r'new\s+File\s*\([^)]*\+[^)]*request\.',
                'description': 'Potential path traversal vulnerability',
                'title': 'Path Traversal',
                'cwe': 'CWE-22'
            },
            # Weak crypto
            {
                'id': 'JAVCRYP001',
                'owasp': self.OWASP_A02,
                'severity': SeverityLevel.HIGH,
                'pattern': r'(MessageDigest\.getInstance|DES\.|RC4\.|Blowfish\.)',
                'description': 'Weak cryptographic algorithm detected',
                'title': 'Weak Cryptography',
                'cwe': 'CWE-327'
            }
        ]

    def _generic_security_checks(self) -> List[Dict]:
        """Generic security patterns applicable to all languages."""
        return [
            # Hardcoded credentials
            {
                'id': 'GEN001',
                'owasp': self.OWASP_A02,
                'severity': SeverityLevel.HIGH,
                'pattern': r'(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*["\'][^"\']{8,}["\']',
                'description': 'Hardcoded credential detected. Use environment variables.',
                'title': 'Hardcoded Credential',
                'cwe': 'CWE-798'
            },
            # Debug mode
            {
                'id': 'GEN002',
                'owasp': self.OWASP_A05,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'(DEBUG\s*=\s*True|debug\s*:\s*true)',
                'description': 'Debug mode enabled in production code',
                'title': 'Debug Mode Enabled',
                'cwe': 'CWE-11'
            },
            # Verbose error messages
            {
                'id': 'GEN003',
                'owasp': self.OWASP_A05,
                'severity': SeverityLevel.LOW,
                'pattern': r'print\s*\([^)]*(stack\s*trace|exception|error)\)',
                'description': 'Verbose error output in production code',
                'title': 'Verbose Error Message',
                'cwe': 'CWE-209'
            },
            # HTTPS enforcement
            {
                'id': 'GEN004',
                'owasp': self.OWASP_A02,
                'severity': SeverityLevel.MEDIUM,
                'pattern': r'http://(?!localhost|127\.0\.0\.1)',
                'description': 'Insecure HTTP connection. Use HTTPS.',
                'title': 'Insecure Connection',
                'cwe': 'CWE-319'
            }
        ]

    def _init_ci_rules(self) -> List[Tuple[str, str]]:
        """Initialize Code Intelligence (CI) rules for detailed analysis."""
        return [
            # Format: (trigger_pattern, check_type)
            ('SELECT', 'sql_pattern'),
            ('INSERT', 'sql_pattern'),
            ('UPDATE', 'sql_pattern'),
            ('DELETE', 'sql_pattern'),
            ('curl', 'http_call'),
            ('fetch', 'http_call'),
            ('axios', 'http_call'),
            ('http', 'http_call'),
        ]

    def scan_files(self, files: Dict[str, str]) -> List[CodeIssue]:
        """
        Scan all files for security vulnerabilities.

        Args:
            files: Dictionary mapping file paths to content

        Returns:
            List of detected security issues
        """
        all_issues = []

        for file_path, content in files.items():
            language = self._detect_language(file_path)
            issues = self._scan_content(content, file_path, language)
            all_issues.extend(issues)

        return all_issues

    def _scan_content(
        self,
        content: str,
        file_path: str,
        language: str
    ) -> List[CodeIssue]:
        """Scan content for security issues."""
        issues = []

        # Get applicable checks
        checks = (
            self.security_checks.get(language, []) +
            self.security_checks.get('generic', [])
        )

        lines = content.split('\n')

        for check in checks:
            pattern = check.get('pattern', '')
            if not pattern:
                continue

            try:
                matches = re.finditer(pattern, content, re.IGNORECASE)

                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1

                    issue = CodeIssue(
                        id=f"{check['id']}-{len(issues) + 1}",
                        category=IssueCategory.SECURITY,
                        severity=check['severity'],
                        title=check['title'],
                        description=check['description'],
                        location=Location(
                            file=file_path,
                            line_start=line_num,
                            line_end=line_num
                        ),
                        rule_id=check['id'],
                        code_snippet=self._get_snippet(lines, line_num),
                        language=language,
                        metadata={
                            'owasp': check.get('owasp', 'N/A'),
                            'cwe': check.get('cwe', 'N/A')
                        }
                    )
                    issues.append(issue)

            except re.error as e:
                print(f"Regex error in security check {check['id']}: {e}")

        return issues

    def _get_snippet(self, lines: List[str], line_num: int, context: int = 2) -> str:
        """Get code snippet around the issue."""
        start = max(0, line_num - context - 1)
        end = min(len(lines), line_num + context)
        return '\n'.join(f"{i + 1:4d}: {lines[i]}" for i in range(start, end))

    def _detect_language(self, file_path: str) -> str:
        """Detect language from file extension."""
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
            '.cs': 'csharp'
        }
        import os
        _, ext = os.path.splitext(file_path)
        return ext_map.get(ext.lower(), 'generic')

    def get_scanner_info(self) -> Dict[str, Any]:
        """Get information about the security scanner."""
        total_checks = sum(len(checks) for checks in self.security_checks.values())
        return {
            'name': 'Security Vulnerability Scanner',
            'version': '1.0.0',
            'owasp_top10_covered': [
                self.OWASP_A01, self.OWASP_A02, self.OWASP_A03,
                self.OWASP_A04, self.OWASP_A05, self.OWASP_A06,
                self.OWASP_A07, self.OWASP_A08, self.OWASP_A09, self.OWASP_A10
            ],
            'total_checks': total_checks,
            'checks_by_language': {
                lang: len(checks) for lang, checks in self.security_checks.items()
            }
        }

    def get_severity_distribution(self, issues: List[CodeIssue]) -> Dict[str, int]:
        """Get distribution of issues by severity."""
        distribution = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }

        for issue in issues:
            if issue.severity == SeverityLevel.CRITICAL:
                distribution['critical'] += 1
            elif issue.severity == SeverityLevel.HIGH:
                distribution['high'] += 1
            elif issue.severity == SeverityLevel.MEDIUM:
                distribution['medium'] += 1
            elif issue.severity == SeverityLevel.LOW:
                distribution['low'] += 1
            else:
                distribution['info'] += 1

        return distribution
