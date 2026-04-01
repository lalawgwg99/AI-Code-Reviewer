"""
AI Code Reviewer - Web Application
Flask-based web interface for code review.
"""

import os
import uuid
import threading
from datetime import datetime
from typing import Dict, Any, Optional

from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS

from ..core.orchestrator import CodeReviewOrchestrator
from ..core.models import ReviewResult, ReviewStatus


# Store for review sessions
reviews: Dict[str, Dict[str, Any]] = {}


def create_app():
    """Create and configure Flask application."""
    app = Flask(__name__,
                template_folder='templates',
                static_folder='static')
    CORS(app)

    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-key')
    app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max

    # Initialize orchestrator
    config = {
        'max_workers': 4,
        'static_analysis': {},
        'security': {},
        'quality': {},
        'ai': {'provider': 'mock'},
        'git': {}
    }
    orchestrator = CodeReviewOrchestrator(config)

    @app.route('/')
    def index():
        """Home page."""
        return render_template('index.html')

    @app.route('/api/review', methods=['POST'])
    def start_review():
        """Start a new code review."""
        data = request.get_json()

        if not data:
            return jsonify({'error': 'No data provided'}), 400

        repo_url = data.get('repository')
        branch = data.get('branch', 'main')
        provider = data.get('provider', 'local')
        token = data.get('token')

        if not repo_url:
            return jsonify({'error': 'Repository URL/path is required'}), 400

        # Create review session
        review_id = str(uuid.uuid4())

        reviews[review_id] = {
            'id': review_id,
            'repository': repo_url,
            'branch': branch,
            'provider': provider,
            'status': 'pending',
            'progress': 0,
            'created_at': datetime.now().isoformat(),
            'result': None,
            'error': None
        }

        # Start review in background
        def run_review():
            try:
                result = orchestrator.create_review(
                    repository_url=repo_url,
                    branch=branch,
                    provider=provider,
                    token=token,
                    progress_callback=lambda p: update_progress(review_id, p)
                )
                reviews[review_id]['result'] = result.to_dict()
                reviews[review_id]['status'] = 'completed'
                reviews[review_id]['progress'] = 100
            except Exception as e:
                reviews[review_id]['status'] = 'failed'
                reviews[review_id]['error'] = str(e)

        def update_progress(review_id, progress_info):
            reviews[review_id]['progress'] = progress_info.get('progress', 0)
            reviews[review_id]['stage'] = progress_info.get('stage', '')
            reviews[review_id]['message'] = progress_info.get('message', '')

        thread = threading.Thread(target=run_review)
        thread.start()

        return jsonify({
            'review_id': review_id,
            'status': 'started'
        })

    @app.route('/api/review/<review_id>', methods=['GET'])
    def get_review(review_id):
        """Get review status and results."""
        if review_id not in reviews:
            return jsonify({'error': 'Review not found'}), 404

        return jsonify(reviews[review_id])

    @app.route('/api/reviews', methods=['GET'])
    def list_reviews():
        """List all reviews."""
        review_list = [
            {
                'id': r['id'],
                'repository': r['repository'],
                'branch': r['branch'],
                'status': r['status'],
                'progress': r['progress'],
                'created_at': r['created_at'],
                'quality_score': r['result']['overall_quality_score'] if r['result'] else None
            }
            for r in reviews.values()
        ]
        return jsonify({'reviews': review_list})

    @app.route('/api/review/<review_id>', methods=['DELETE'])
    def delete_review(review_id):
        """Delete a review."""
        if review_id not in reviews:
            return jsonify({'error': 'Review not found'}), 404

        del reviews[review_id]
        return jsonify({'success': True})

    @app.route('/api/analyzer/info', methods=['GET'])
    def analyzer_info():
        """Get analyzer information."""
        return jsonify(orchestrator.get_analyzer_stats())

    @app.route('/api/analyzer/languages', methods=['GET'])
    def supported_languages():
        """Get supported languages."""
        return jsonify({'languages': orchestrator.get_supported_languages()})

    return app


# Create default app instance
app = create_app()


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
