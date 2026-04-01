"""
Git Client Integration - Handles connections to Git providers.
Supports local repositories, GitHub, and GitLab.
"""

import os
import tempfile
import shutil
from typing import Dict, List, Optional, Any
from pathlib import Path


class GitClient:
    """
    Git client for fetching and analyzing repositories.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.temp_dir = None

    def fetch_local_files(self, repo_path: str) -> Dict[str, str]:
        """
        Fetch all files from a local repository.

        Args:
            repo_path: Path to local repository

        Returns:
            Dictionary mapping file paths to content
        """
        files = {}
        exclude_patterns = self.config.get('exclude_patterns', [
            'node_modules', '__pycache__', '.git', '.venv',
            '*.pyc', '*.pyo', '*.so', '*.dll', '.env'
        ])

        repo_path = Path(repo_path)

        if not repo_path.exists():
            raise FileNotFoundError(f"Repository path not found: {repo_path}")

        for root, dirs, filenames in os.walk(repo_path):
            # Filter out excluded directories
            dirs[:] = [d for d in dirs if not self._should_exclude(d, exclude_patterns)]

            for filename in filenames:
                if self._should_exclude(filename, exclude_patterns):
                    continue

                file_path = Path(root) / filename

                # Check file size
                try:
                    if file_path.stat().st_size > self.config.get('max_file_size', 1000000):
                        continue
                except OSError:
                    continue

                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        rel_path = str(file_path.relative_to(repo_path))
                        files[rel_path] = content
                except Exception as e:
                    print(f"Error reading {file_path}: {e}")

        return files

    def fetch_github_files(
        self,
        repo_url: str,
        branch: str = "main",
        token: Optional[str] = None
    ) -> Dict[str, str]:
        """
        Fetch files from a GitHub repository.

        Args:
            repo_url: GitHub repository URL or owner/repo format
            branch: Branch to fetch from
            token: Optional GitHub token for private repos

        Returns:
            Dictionary mapping file paths to content
        """
        try:
            from github import Github
        except ImportError:
            raise ImportError("PyGithub is required. Install with: pip install pygithub")

        # Parse repo URL or owner/repo format
        if '/' in repo_url and not repo_url.startswith('http'):
            owner, repo = repo_url.split('/')[-2:]
        else:
            # Extract from URL
            parts = repo_url.rstrip('/').replace('https://github.com/', '').replace('http://github.com/', '').split('/')
            if len(parts) >= 2:
                owner, repo = parts[0], parts[1]
            else:
                raise ValueError(f"Invalid GitHub URL: {repo_url}")

        # Initialize GitHub client
        if token:
            g = Github(token)
        else:
            g = Github()

        repo = g.get_repo(f"{owner}/{repo}")
        contents = repo.get_contents("", ref=branch)

        files = {}
        self.temp_dir = tempfile.mkdtemp()

        while contents:
            file_content = contents.pop(0)
            if file_content.type == "dir":
                contents.extend(repo.get_contents(file_content.path, ref=branch))
            else:
                try:
                    # Download file
                    file_path = os.path.join(self.temp_dir, file_content.path)
                    os.makedirs(os.path.dirname(file_path), exist_ok=True)

                    with open(file_path, 'wb') as f:
                        f.write(file_content.decoded_content)

                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        files[file_content.path] = f.read()
                except Exception as e:
                    print(f"Error fetching {file_content.path}: {e}")

        return files

    def fetch_gitlab_files(
        self,
        repo_url: str,
        branch: str = "main",
        token: Optional[str] = None
    ) -> Dict[str, str]:
        """
        Fetch files from a GitLab repository.

        Args:
            repo_url: GitLab repository URL
            branch: Branch to fetch from
            token: Optional GitLab token

        Returns:
            Dictionary mapping file paths to content
        """
        try:
            import gitlab
        except ImportError:
            raise ImportError("python-gitlab is required. Install with: pip install python-gitlab")

        # Extract project path from URL
        parts = repo_url.rstrip('/').replace('https://gitlab.com/', '').replace('http://gitlab.com/', '').split('/')
        if len(parts) >= 2:
            project_path = '/'.join(parts[-2:])
        else:
            raise ValueError(f"Invalid GitLab URL: {repo_url}")

        # Initialize GitLab client
        if token:
            gl = gitlab.Gitlab(api_url='https://gitlab.com', private_token=token)
        else:
            gl = gitlab.Gitlab()

        project = gl.projects.get(project_path)
        items = project.repository_tree(ref=branch, recursive=True)

        files = {}
        self.temp_dir = tempfile.mkdtemp()

        for item in items:
            if item['type'] == 'blob':
                try:
                    file_content = project.files.get(item['path'], ref=branch)
                    content = file_content.decode()
                    files[item['path']] = content
                except Exception as e:
                    print(f"Error fetching {item['path']}: {e}")

        return files

    def get_diff_files(
        self,
        repo_path: str,
        base_commit: str,
        head_commit: str
    ) -> List[Dict[str, Any]]:
        """
        Get files changed between two commits.

        Args:
            repo_path: Path to repository
            base_commit: Base commit SHA
            head_commit: Head commit SHA

        Returns:
            List of changed files with diffs
        """
        try:
            import git
        except ImportError:
            raise ImportError("GitPython is required. Install with: pip install gitpython")

        repo = git.Repo(repo_path)

        try:
            base = repo.commit(base_commit)
            head = repo.commit(head_commit)

            diff = base.diff(head)

            changes = []
            for d in diff:
                changes.append({
                    'path': d.a_path if d.a_path else d.b_path,
                    'status': 'added' if d.new_file else ('deleted' if d.deleted_file else 'modified'),
                    'diff': d.diff.decode('utf-8', errors='ignore') if d.diff else ''
                })

            return changes

        except git.exc.GitCommandError as e:
            raise ValueError(f"Invalid commit SHA: {e}")

    def get_file_history(
        self,
        repo_path: str,
        file_path: str,
        max_count: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Get commit history for a specific file.

        Args:
            repo_path: Path to repository
            file_path: Path to file within repo
            max_count: Maximum number of commits to return

        Returns:
            List of commit information
        """
        try:
            import git
        except ImportError:
            raise ImportError("GitPython is required. Install with: pip install gitpython")

        repo = git.Repo(repo_path)

        try:
            commits = list(repo.iter_commits(paths=file_path, max_count=max_count))

            history = []
            for commit in commits:
                history.append({
                    'sha': commit.hexsha[:7],
                    'author': str(commit.author),
                    'date': commit.committed_datetime.isoformat(),
                    'message': commit.message.strip()
                })

            return history

        except git.exc.GitCommandError:
            return []

    def clone_repository(
        self,
        repo_url: str,
        branch: str = "main",
        token: Optional[str] = None
    ) -> str:
        """
        Clone a repository to a temporary directory.

        Args:
            repo_url: Repository URL
            branch: Branch to clone
            token: Optional authentication token

        Returns:
            Path to cloned repository
        """
        try:
            import git
        except ImportError:
            raise ImportError("GitPython is required. Install with: pip install gitpython")

        # Clean up previous temp directory
        if self.temp_dir and os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

        self.temp_dir = tempfile.mkdtemp()

        # Prepare URL with token if provided
        if token:
            if 'github.com' in repo_url:
                url = repo_url.replace('https://', f'https://{token}@')
            elif 'gitlab.com' in repo_url:
                url = repo_url.replace('https://gitlab.com', f'https://oauth2:{token}@gitlab.com')
            else:
                url = repo_url
        else:
            url = repo_url

        try:
            git.Repo.clone_from(url, self.temp_dir, branch=branch)
            return self.temp_dir
        except git.exc.GitCommandError as e:
            raise ValueError(f"Failed to clone repository: {e}")

    def cleanup(self):
        """Clean up temporary files."""
        if self.temp_dir and os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
            self.temp_dir = None

    def _should_exclude(self, name: str, patterns: List[str]) -> bool:
        """Check if a file/directory should be excluded."""
        import fnmatch

        for pattern in patterns:
            if fnmatch.fnmatch(name, pattern):
                return True
            if pattern.startswith('*.') and name.endswith(pattern[1:]):
                return True
        return False

    def get_supported_providers(self) -> List[str]:
        """Get list of supported Git providers."""
        return ["local", "github", "gitlab"]

    def __del__(self):
        """Cleanup on deletion."""
        self.cleanup()
