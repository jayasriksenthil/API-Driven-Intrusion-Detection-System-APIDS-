#!/usr/bin/env python
"""
One-click runner for Security Monitoring System
"""

import subprocess
import os
import sys
import time
import webbrowser

def print_banner():
    print("=" * 60)
    print("🔒 SECURITY MONITORING SYSTEM")
    print("=" * 60)
    print("Starting both backend and frontend servers...")
    print("=" * 60)

def check_dependencies():
    """Check if required packages are installed"""
    print("\n📦 Checking dependencies...")
    
    try:
        import flask
        import flask_cors
        import bcrypt
        print("✅ All dependencies found")
        return True
    except ImportError as e:
        print(f"❌ Missing dependency: {e}")
        print("\nPlease install dependencies first:")
        print("  cd backend")
        print("  pip install -r requirements.txt")
        return False

def setup_database():
    """Run database setup if needed"""
    if not os.path.exists('security_monitor.db'):
        print("\n🗄️  Database not found. Setting up...")
        subprocess.run([sys.executable, 'setup_db.py'], check=True)
    else:
        print("\n✅ Database already exists")

def run_backend():
    """Start the Flask backend server"""
    print("\n🚀 Starting Backend Server...")
    
    # Change to backend directory
    backend_dir = os.path.join(os.getcwd(), 'backend')
    os.chdir(backend_dir)
    
    # Start backend process
    backend_process = subprocess.Popen(
        [sys.executable, 'app.py'],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True
    )
    
    return backend_process

def run_frontend():
    """Start the frontend HTTP server"""
    print("\n🌐 Starting Frontend Server...")
    
    # Change to frontend directory
    frontend_dir = os.path.join(os.path.dirname(os.getcwd()), 'frontend')
    os.chdir(frontend_dir)
    
    # Start frontend process
    frontend_process = subprocess.Popen(
        [sys.executable, '-m', 'http.server', '8000'],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True
    )
    
    return frontend_process

def open_browser():
    """Open the browser with the login page"""
    print("\n🌐 Opening browser...")
    time.sleep(2)  # Wait for servers to start
    webbrowser.open('http://127.0.0.1:8000/login.html')

def main():
    print_banner()
    
    # Check dependencies
    if not check_dependencies():
        sys.exit(1)
    
    # Setup database
    setup_database()
    
    # Start servers
    backend_process = run_backend()
    frontend_process = run_frontend()
    
    # Open browser
    open_browser()
    
    print("\n" + "=" * 60)
    print("✅ BOTH SERVERS ARE RUNNING!")
    print("=" * 60)
    print("📍 Backend:  http://127.0.0.1:5000")
    print("📍 Frontend: http://127.0.0.1:8000")
    print("📍 Login:    http://127.0.0.1:8000/login.html")
    print("📍 Register: http://127.0.0.1:8000/register.html")
    print("=" * 60)
    print("Press Ctrl+C to stop both servers")
    print("=" * 60)
    
    try:
        # Wait for processes
        backend_process.wait()
        frontend_process.wait()
    except KeyboardInterrupt:
        print("\n\n🛑 Shutting down servers...")
        backend_process.terminate()
        frontend_process.terminate()
        print("✅ Servers stopped")
        sys.exit(0)

if __name__ == "__main__":
    main()