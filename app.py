from flask import Flask, request, jsonify, render_template
import requests
import json
import os
import time
import hashlib
import base64
from datetime import datetime
from urllib.parse import urlparse
import re

app = Flask(__name__)

# Use environment variable for API key security
VT_API_KEY = os.getenv('VT_API_KEY', '4969fcc16eeb45a34db52b7e6cdc6d0cc8e734dda7a6c20b4c0bcf17f0e78bed')
DATA_FILE = 'data.json'
RATE_LIMIT_DELAY = 15  # seconds between requests for free tier


def is_valid_url(url):
    """Validate URL format"""
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except:
        return False


def sanitize_url(url):
    """Basic URL sanitization"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url.strip()


def save_to_json(data):
    """Save data to JSON file with error handling"""
    try:
        if os.path.exists(DATA_FILE):
            with open(DATA_FILE, 'r') as file:
                existing_data = json.load(file)
        else:
            existing_data = []

        existing_data.append(data)
        with open(DATA_FILE, 'w') as file:
            json.dump(existing_data, file, indent=4)
    except Exception as e:
        print(f"Error saving to JSON: {e}")


def get_url_id(url):
    """Get URL ID for VirusTotal API"""
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    return url_id


def check_existing_analysis(url):
    """Check if URL was already analyzed recently"""
    try:
        headers = {"x-apikey": VT_API_KEY}
        url_id = get_url_id(url)
        
        # Check existing analysis
        check_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        response = requests.get(check_url, headers=headers)
        
        if response.status_code == 200:
            return response.json()
        return None
    except Exception as e:
        print(f"Error checking existing analysis: {e}")
        return None


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/check_url', methods=['POST'])
def check_url():
    try:
        # Input validation
        if not request.json or 'url' not in request.json:
            return jsonify({'success': False, 'error': 'URL is required'})
        
        url = request.json['url'].strip()
        
        if not url:
            return jsonify({'success': False, 'error': 'URL cannot be empty'})
        
        # Sanitize and validate URL
        url = sanitize_url(url)
        if not is_valid_url(url):
            return jsonify({'success': False, 'error': 'Invalid URL format'})

        headers = {"x-apikey": VT_API_KEY}
        
        # First, check if we have existing analysis
        existing_analysis = check_existing_analysis(url)
        
        if existing_analysis:
            # Use existing analysis
            stats = existing_analysis['data']['attributes']['last_analysis_stats']
            result = {
                'url': url,
                'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0),
                'harmless': stats.get('harmless', 0),
                'undetected': stats.get('undetected', 0),
                'timeout': stats.get('timeout', 0),
                'analysis_date': existing_analysis['data']['attributes'].get('last_analysis_date', 'Unknown'),
                'source': 'existing_analysis'
            }
        else:
            # Submit new URL for analysis
            data = {"url": url}
            submit_response = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data=data
            )
            
            if submit_response.status_code == 429:
                return jsonify({'success': False, 'error': 'Rate limit exceeded. Please try again later.'})
            
            if submit_response.status_code != 200:
                return jsonify({'success': False, 'error': f'Submission failed: {submit_response.status_code}'})

            analysis_id = submit_response.json()['data']['id']
            
            # Wait for analysis to complete (with timeout)
            max_attempts = 12  # 3 minutes max wait
            attempt = 0
            
            while attempt < max_attempts:
                time.sleep(15)  # Wait 15 seconds between checks
                
                analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                result_response = requests.get(analysis_url, headers=headers)
                
                if result_response.status_code != 200:
                    return jsonify({'success': False, 'error': f'Failed to fetch result: {result_response.status_code}'})
                
                result_data = result_response.json()
                
                # Check if analysis is complete
                if result_data['data']['attributes']['status'] == 'completed':
                    stats = result_data['data']['attributes']['stats']
                    result = {
                        'url': url,
                        'malicious': stats.get('malicious', 0),
                        'suspicious': stats.get('suspicious', 0),
                        'harmless': stats.get('harmless', 0),
                        'undetected': stats.get('undetected', 0),
                        'timeout': stats.get('timeout', 0),
                        'analysis_date': datetime.now().isoformat(),
                        'source': 'new_analysis'
                    }
                    break
                
                attempt += 1
            else:
                return jsonify({'success': False, 'error': 'Analysis timeout. Please try again later.'})

        # Determine threat level
        threat_level = 'Safe'
        if result['malicious'] > 0:
            threat_level = 'Malicious'
        elif result['suspicious'] > 2:
            threat_level = 'Suspicious'
        elif result['suspicious'] > 0:
            threat_level = 'Potentially Suspicious'
        
        result['threat_level'] = threat_level
        
        # Save result to JSON
        save_to_json({
            'url': url,
            'result': result,
            'timestamp': datetime.now().isoformat(),
            'user_ip': request.remote_addr  # For tracking purposes
        })

        return jsonify({'success': True, 'result': result})

    except requests.exceptions.RequestException as e:
        return jsonify({'success': False, 'error': f'Network error: {str(e)}'})
    except Exception as e:
        return jsonify({'success': False, 'error': f'An error occurred: {str(e)}'})


@app.route('/history', methods=['GET'])
def get_history():
    """Get analysis history"""
    try:
        if os.path.exists(DATA_FILE):
            with open(DATA_FILE, 'r') as file:
                data = json.load(file)
            return jsonify({'success': True, 'history': data[-10:]})  # Last 10 results
        else:
            return jsonify({'success': True, 'history': []})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.errorhandler(404)
def not_found(error):
    return jsonify({'success': False, 'error': 'Endpoint not found'}), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({'success': False, 'error': 'Internal server error'}), 500


if __name__ == '__main__':
    # Security: Don't run with debug=True in production
    app.run(debug=False, host='127.0.0.1', port=5000)