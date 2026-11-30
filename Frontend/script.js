// API Configuration
const API_BASE_URL = 'http://127.0.0.1:5000';

// Helper function for API calls with credentials
async function apiCall(endpoint, method, data = null) {
    const url = `${API_BASE_URL}${endpoint}`;
    
    const options = {
        method: method,
        headers: {
            'Content-Type': 'application/json',
        },
        credentials: 'include'  // Important for sessions!
    };
    
    if (data) {
        options.body = JSON.stringify(data);
    }
    
    try {
        const response = await fetch(url, options);
        const result = await response.json();
        
        if (!response.ok) {
            throw new Error(result.error || `HTTP ${response.status}`);
        }
        
        return result;
    } catch (error) {
        console.error('API Error:', error);
        throw error;
    }
}

// ========== REGISTRATION PAGE ==========
if (document.getElementById('registerForm')) {
    const form = document.getElementById('registerForm');
    const messageDiv = document.getElementById('message');
    
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const username = document.getElementById('username').value.trim();
        const password = document.getElementById('password').value;
        const confirmPassword = document.getElementById('confirm_password').value;
        
        messageDiv.className = 'message';
        messageDiv.textContent = '';
        
        if (username.length < 3) {
            messageDiv.className = 'message error';
            messageDiv.textContent = 'Username must be at least 3 characters';
            return;
        }
        
        if (password !== confirmPassword) {
            messageDiv.className = 'message error';
            messageDiv.textContent = 'Passwords do not match';
            return;
        }
        
        if (password.length < 8) {
            messageDiv.className = 'message error';
            messageDiv.textContent = 'Password must be at least 8 characters';
            return;
        }
        
        const submitBtn = form.querySelector('button');
        const originalText = submitBtn.textContent;
        submitBtn.textContent = 'Registering...';
        submitBtn.disabled = true;
        
        try {
            const result = await apiCall('/register', 'POST', { username, password });
            messageDiv.className = 'message success';
            messageDiv.textContent = result.message || 'Registration successful! Redirecting...';
            
            setTimeout(() => {
                window.location.href = 'login.html';
            }, 2000);
        } catch (error) {
            messageDiv.className = 'message error';
            messageDiv.textContent = error.message;
        } finally {
            submitBtn.textContent = originalText;
            submitBtn.disabled = false;
        }
    });
}

// ========== LOGIN PAGE ==========
if (document.getElementById('loginForm')) {
    const form = document.getElementById('loginForm');
    const messageDiv = document.getElementById('message');
    
    // Check if already logged in
    checkAuthStatus();
    
    async function checkAuthStatus() {
        try {
            const result = await apiCall('/check-auth', 'GET');
            if (result.authenticated) {
                window.location.href = 'dashboard.html';
            }
        } catch (error) {
            // Not authenticated, that's fine
        }
    }
    
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const username = document.getElementById('username').value.trim();
        const password = document.getElementById('password').value;
        
        messageDiv.className = 'message';
        messageDiv.textContent = '';
        
        if (!username || !password) {
            messageDiv.className = 'message error';
            messageDiv.textContent = 'Please enter both username and password';
            return;
        }
        
        const submitBtn = form.querySelector('button');
        const originalText = submitBtn.textContent;
        submitBtn.innerHTML = '<span class="loading"></span> Logging in...';
        submitBtn.disabled = true;
        
        try {
            const result = await apiCall('/login', 'POST', { username, password });
            
            // Store username in localStorage for display
            localStorage.setItem('username', result.username);
            
            messageDiv.className = 'message success';
            messageDiv.textContent = result.message || 'Login successful! Redirecting...';
            
            // Redirect to dashboard
            setTimeout(() => {
                window.location.href = 'dashboard.html';
            }, 1000);
            
        } catch (error) {
            messageDiv.className = 'message error';
            messageDiv.textContent = error.message;
            document.getElementById('password').value = '';
        } finally {
            submitBtn.textContent = originalText;
            submitBtn.disabled = false;
        }
    });
}

// ========== DASHBOARD PAGE ==========
if (window.location.pathname.includes('dashboard.html')) {
    // Check authentication first
    checkAndLoadDashboard();
    
    async function checkAndLoadDashboard() {
        try {
            // Check if authenticated
            const auth = await apiCall('/check-auth', 'GET');
            
            if (!auth.authenticated) {
                console.log('Not authenticated, redirecting to login');
                window.location.href = 'login.html';
                return;
            }
            
            // Display username
            const username = localStorage.getItem('username') || auth.username;
            document.getElementById('usernameDisplay').textContent = `Welcome, ${username}`;
            
            // Load dashboard data
            await loadDashboard();
            
        } catch (error) {
            console.error('Auth check failed:', error);
            window.location.href = 'login.html';
        }
    }
    
    async function loadDashboard() {
        try {
            // Load statistics
            const stats = await apiCall('/dashboard/stats', 'GET');
            
            document.getElementById('totalActivities').textContent = stats.total_activities || 0;
            document.getElementById('loginAttempts').textContent = stats.login_attempts || 0;
            document.getElementById('failedLogins').textContent = stats.failed_logins || 0;
            document.getElementById('uniqueIPs').textContent = stats.unique_ips || 0;
            
            // Load activity logs
            const activity = await apiCall('/activity', 'GET');
            const logsContainer = document.getElementById('activityLogs');
            
            if (logsContainer) {
                if (activity.logs && activity.logs.length > 0) {
                    logsContainer.innerHTML = '';
                    activity.logs.forEach(log => {
                        const logEntry = document.createElement('div');
                        logEntry.className = `log-entry ${log.status || 'info'}`;
                        logEntry.innerHTML = `
                            <div class="log-action"><strong>${log.action}</strong></div>
                            <div class="log-details">Status: ${log.status || 'N/A'}</div>
                            <div class="log-time">Time: ${new Date(log.timestamp).toLocaleString()}</div>
                            <hr>
                        `;
                        logsContainer.appendChild(logEntry);
                    });
                } else {
                    logsContainer.innerHTML = '<div class="text-center">No activity logs found.</div>';
                }
            }
            
            // Load IP addresses
            if (stats.ips_list && stats.ips_list.length > 0) {
                const ipContainer = document.getElementById('ipList');
                if (ipContainer) {
                    ipContainer.innerHTML = '';
                    stats.ips_list.forEach(ip => {
                        const ipItem = document.createElement('div');
                        ipItem.className = 'ip-item';
                        ipItem.innerHTML = `
                            <strong>${ip.ip_address}</strong><br>
                            First seen: ${new Date(ip.first_seen).toLocaleString()}<br>
                            Last seen: ${new Date(ip.last_seen).toLocaleString()}
                        `;
                        ipContainer.appendChild(ipItem);
                    });
                }
            }
            
        } catch (error) {
            console.error('Dashboard load error:', error);
            const logsContainer = document.getElementById('activityLogs');
            if (logsContainer) {
                logsContainer.innerHTML = `<div class="error">Error loading dashboard: ${error.message}</div>`;
            }
        }
    }
    
    // Refresh every 30 seconds
    let refreshInterval = setInterval(loadDashboard, 30000);
    
    // Cleanup on page unload
    window.addEventListener('beforeunload', () => {
        if (refreshInterval) clearInterval(refreshInterval);
    });
    
    // Logout
    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn) {
        logoutBtn.addEventListener('click', async () => {
            try {
                await apiCall('/logout', 'POST');
            } catch (error) {
                console.error('Logout error:', error);
            }
            localStorage.removeItem('username');
            window.location.href = 'login.html';
        });
    }
}

// Add loading spinner CSS if not present
if (!document.querySelector('#loading-style')) {
    const style = document.createElement('style');
    style.id = 'loading-style';
    style.textContent = `
        .loading {
            display: inline-block;
            width: 16px;
            height: 16px;
            border: 2px solid #fff;
            border-radius: 50%;
            border-top-color: transparent;
            animation: spin 0.6s linear infinite;
            margin-right: 8px;
        }
        @keyframes spin {
            to { transform: rotate(360deg); }
        }
    `;
    document.head.appendChild(style);
}