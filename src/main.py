#!/usr/bin/env python3
"""
AI Code Reviewer - Main Entry Point
A comprehensive code review tool powered by AI.
"""

import argparse
import json
import sys
import os
from pathlib import Path
from typing import Optional, List

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.orchestrator import CodeReviewOrchestrator
from src.core.models import ReviewResult, RepositoryConfig


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description='AI Code Reviewer - Intelligent code review tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Review a local repository
  python -m src.main review /path/to/repo

  # Review with specific branch
  python -m src.main review /path/to/repo --branch develop

  # Review GitHub repository
  python -m src.main review owner/repo --provider github --token YOUR_TOKEN

  # Output as JSON
  python -m src.main review /path/to/repo --format json

  # Web server mode
  python -m src.main serve --host 0.0.0.0 --port 5000
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # Review command
    review_parser = subparsers.add_parser('review', help='Review code in a repository')
    review_parser.add_argument('repository', help='Repository path or URL')
    review_parser.add_argument('--branch', '-b', default='main', help='Branch to review')
    review_parser.add_argument('--provider', '-p', choices=['local', 'github', 'gitlab'],
                               default='local', help='Repository provider')
    review_parser.add_argument('--token', '-t', help='API token for private repos')
    review_parser.add_argument('--format', '-f', choices=['text', 'json', 'html'],
                               default='text', help='Output format')
    review_parser.add_argument('--output', '-o', help='Output file path')
    review_parser.add_argument('--files', nargs='+', help='Specific files to review')

    # Serve command
    serve_parser = subparsers.add_parser('serve', help='Start web server')
    serve_parser.add_argument('--host', default='0.0.0.0', help='Host to bind')
    serve_parser.add_argument('--port', type=int, default=5000, help='Port to bind')
    serve_parser.add_argument('--debug', action='store_true', help='Enable debug mode')

    # Info command
    info_parser = subparsers.add_parser('info', help='Show analyzer information')

    return parser.parse_args()


def cmd_review(args):
    """Execute code review."""
    print(f"🔍 Starting code review for: {args.repository}")
    print(f"   Provider: {args.provider}")
    print(f"   Branch: {args.branch}")
    print()

    # Initialize orchestrator
    config = {
        'max_workers': 4,
        'static_analysis': {},
        'security': {},
        'quality': {},
        'ai': {'provider': 'mock'},  # Use mock AI if no API key
        'git': {}
    }

    orchestrator = CodeReviewOrchestrator(config)

    # Create review
    result = orchestrator.create_review(
        repository_url=args.repository,
        branch=args.branch,
        provider=args.provider,
        token=args.token,
        files=args.files,
        progress_callback=lambda p: print(f"   [{p['progress']:.0f}%] {p['message']}")
    )

    # Output results
    if args.format == 'json':
        output = result.to_json()
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
            print(f"\n✅ Results saved to: {args.output}")
        else:
            print(output)
    else:
        print_results(result)


def cmd_serve(args):
    """Start web server."""
    from src.web.app import create_app

    app = create_app()
    print(f"🌐 Starting web server at http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug)


def cmd_info(args):
    """Show analyzer information."""
    config = {
        'static_analysis': {},
        'security': {},
        'quality': {},
        'ai': {'provider': 'mock'},
        'git': {}
    }

    orchestrator = CodeReviewOrchestrator(config)

    print("📊 AI Code Reviewer - Analyzer Information")
    print("=" * 50)

    print("\n🎯 Supported Languages:")
    for lang in orchestrator.get_supported_languages():
        print(f"   • {lang}")

    print("\n🔧 Analyzer Status:")
    stats = orchestrator.get_analyzer_stats()
    for name, info in stats.items():
        status = "✅ Enabled" if info.get('enabled', False) else "❌ Disabled"
        print(f"   • {name}: {status}")
        if info.get('rules_count'):
            print(f"     Rules: {info['rules_count']}")
        if info.get('model'):
            print(f"     Model: {info['model']}")


def print_results(result: ReviewResult):
    """Print review results in text format."""
    print("\n" + "=" * 60)
    print("📋 CODE REVIEW RESULTS")
    print("=" * 60)

    print(f"\n📁 Repository: {result.repository}")
    print(f"🌿 Branch: {result.branch}")
    print(f"⏱️  Duration: {result.duration_seconds:.2f}s")
    print(f"📊 Overall Quality Score: {result.overall_quality_score:.1f}/100")

    # Summary
    print("\n📈 SUMMARY")
    print("-" * 40)
    print(f"   Total Files: {len(result.files)}")
    print(f"   Total Issues: {result.total_issues}")

    print("\n   Issues by Severity:")
    for severity, count in result.issues_by_severity.items():
        icon = "🔴" if severity == "critical" else "🟠" if severity == "high" else "🟡" if severity == "medium" else "🟢"
        print(f"      {icon} {severity.upper()}: {count}")

    print("\n   Issues by Category:")
    for category, count in result.issues_by_category.items():
        print(f"      • {category}: {count}")

    # Top issues
    all_issues = []
    for file_analysis in result.files:
        all_issues.extend(file_analysis.issues)

    if all_issues:
        print("\n⚠️  TOP ISSUES")
        print("-" * 40)

        # Sort by severity
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        all_issues.sort(key=lambda x: severity_order.get(x.severity.value, 5))

        for i, issue in enumerate(all_issues[:10], 1):
            print(f"\n   {i}. [{issue.severity.value.upper()}] {issue.title}")
            print(f"      📍 {issue.location.file}:{issue.location.line_start}")
            print(f"      📝 {issue.description}")
            if issue.suggestion:
                print(f"      💡 {issue.suggestion}")

    # Files with most issues
    if result.files:
        print("\n📄 FILES WITH MOST ISSUES")
        print("-" * 40)

        file_issue_counts = [(f.file_path, len(f.issues)) for f in result.files]
        file_issue_counts.sort(key=lambda x: x[1], reverse=True)

        for path, count in file_issue_counts[:5]:
            print(f"   • {path}: {count} issues")

    # Recommendation
    print("\n" + "=" * 60)
    print(f"🎯 RECOMMENDATION: {result.summary.get('recommendation', 'Review completed')}")
    print("=" * 60)


def main():
    """Main entry point."""
    args = parse_args()

    if args.command == 'review':
        cmd_review(args)
    elif args.command == 'serve':
        cmd_serve(args)
    elif args.command == 'info':
        cmd_info(args)
    else:
        # Default: show help
        parse_args()


if __name__ == '__main__':
    main()
