/**
 * Ultra-Fast Client-Side DDoS Protection
 * Latency: 0ms (immediate detection)
 * Cost: $0 (runs in browser)
 * 
 * Deploy: Add this script to your website's <head> section
 * Usage: <script src="client_side_protection.js"></script>
 */

(function() {
    'use strict';
    
    // Configuration
    const CONFIG = {
        // Detection thresholds
        MAX_REQUESTS_PER_10SEC: 50,
        MAX_RAPID_REQUESTS: 5,        // Requests within 100ms
        MIN_MOUSE_EVENTS: 1,          // Expected mouse events in 5 seconds
        HONEYPOT_PATHS: [
            '/admin-secret.html',
            '/wp-admin-hidden/',
            '/.env-backup',
            '/config.php.bak'
        ],
        
        // Reporting
        THREAT_REPORT_ENDPOINT: '/api/ddos-threat-report',
        BLOCK_ENDPOINT: '/api/immediate-block',
        
        // Behavioral analysis
        ANALYSIS_WINDOW_MS: 5000,     // 5 seconds
        SUSPICIOUS_PATTERNS: {
            NO_MOUSE_MOVEMENT: 'no_mouse_movement',
            RAPID_FIRE_REQUESTS: 'rapid_requests', 
            HIGH_REQUEST_RATE: 'high_rate',
            HONEYPOT_ACCESS: 'honeypot_triggered',
            SUSPICIOUS_TIMING: 'timing_pattern',
            BOT_BEHAVIOR: 'bot_detected'
        }
    };
    
    // State tracking
    let state = {
        requestCount: 0,
        lastRequestTime: 0,
        sessionStart: Date.now(),
        mouseEvents: 0,
        rapidRequestCount: 0,
        suspiciousScore: 0,
        lastReset: Date.now(),
        blockedIPs: new Set(),
        threatHistory: []
    };
    
    // Threat reporting queue (prevents flooding)
    let reportQueue = [];
    let isReporting = false;
    
    /**
     * Main initialization - sets up all detection mechanisms
     */
    function initializeProtection() {
        console.log('🛡️ Ultra-Fast DDoS Protection Active');
        
        // Setup detection mechanisms
        setupRateLimit();
        setupBehavioralAnalysis();
        setupHoneypots();
        setupRequestInterception();
        setupTimingAnalysis();
        
        // Start background monitoring
        startBackgroundMonitoring();
        
        // Setup cleanup intervals
        setInterval(cleanupState, 60000);  // Every minute
        setInterval(processReportQueue, 1000);  // Every second
    }
    
    /**
     * Rate limiting detection
     */
    function setupRateLimit() {
        // Override fetch to monitor requests
        const originalFetch = window.fetch;
        window.fetch = function(...args) {
            trackRequest();
            return originalFetch.apply(this, args);
        };
        
        // Override XMLHttpRequest
        const originalXHR = window.XMLHttpRequest.prototype.open;
        window.XMLHttpRequest.prototype.open = function(...args) {
            trackRequest();
            return originalXHR.apply(this, args);
        };
        
        // Track page loads
        window.addEventListener('beforeunload', trackRequest);
    }
    
    function trackRequest() {
        const now = Date.now();
        const timeSinceReset = now - state.lastReset;
        
        // Reset counter every 10 seconds
        if (timeSinceReset > 10000) {
            state.requestCount = 0;
            state.rapidRequestCount = 0;
            state.lastReset = now;
        }
        
        state.requestCount++;
        
        // Check for rapid-fire requests
        if (now - state.lastRequestTime < 100) {
            state.rapidRequestCount++;
            
            if (state.rapidRequestCount >= CONFIG.MAX_RAPID_REQUESTS) {
                reportThreat(CONFIG.SUSPICIOUS_PATTERNS.RAPID_FIRE_REQUESTS, {
                    rapid_requests: state.rapidRequestCount,
                    interval_ms: now - state.lastRequestTime,
                    total_requests: state.requestCount
                });
            }
        }
        
        state.lastRequestTime = now;
        
        // Check rate limit
        if (state.requestCount > CONFIG.MAX_REQUESTS_PER_10SEC) {
            reportThreat(CONFIG.SUSPICIOUS_PATTERNS.HIGH_REQUEST_RATE, {
                requests_per_10sec: state.requestCount,
                time_window: timeSinceReset,
                session_duration: now - state.sessionStart
            });
        }
    }
    
    /**
     * Behavioral analysis - detects bot patterns
     */
    function setupBehavioralAnalysis() {
        // Mouse movement tracking
        let mouseEventCount = 0;
        document.addEventListener('mousemove', function() {
            mouseEventCount++;
            state.mouseEvents = mouseEventCount;
        });
        
        // Keyboard interaction tracking
        let keyboardEvents = 0;
        document.addEventListener('keydown', function() {
            keyboardEvents++;
        });
        
        // Scroll tracking
        let scrollEvents = 0;
        window.addEventListener('scroll', function() {
            scrollEvents++;
        });
        
        // Analyze behavior after 5 seconds
        setTimeout(function() {
            analyzeBehavior(mouseEventCount, keyboardEvents, scrollEvents);
        }, CONFIG.ANALYSIS_WINDOW_MS);
    }
    
    function analyzeBehavior(mouseEvents, keyboardEvents, scrollEvents) {
        let suspiciousFactors = [];
        let suspiciousScore = 0;
        
        // No mouse movement but multiple requests
        if (mouseEvents === 0 && state.requestCount > 10) {
            suspiciousFactors.push('no_mouse_interaction');
            suspiciousScore += 40;
        }
        
        // No human interaction at all
        if (mouseEvents === 0 && keyboardEvents === 0 && scrollEvents === 0) {
            suspiciousFactors.push('no_human_interaction');
            suspiciousScore += 30;
        }
        
        // Requests but no page interaction
        if (state.requestCount > 20 && (mouseEvents + keyboardEvents + scrollEvents) === 0) {
            suspiciousFactors.push('requests_without_interaction');
            suspiciousScore += 50;
        }
        
        // Perfect timing patterns (bots often have consistent timing)
        if (checkSuspiciousTiming()) {
            suspiciousFactors.push('suspicious_timing');
            suspiciousScore += 35;
        }
        
        if (suspiciousScore >= 60) {
            reportThreat(CONFIG.SUSPICIOUS_PATTERNS.BOT_BEHAVIOR, {
                suspicious_score: suspiciousScore,
                factors: suspiciousFactors,
                mouse_events: mouseEvents,
                keyboard_events: keyboardEvents,
                scroll_events: scrollEvents,
                request_count: state.requestCount,
                session_duration: Date.now() - state.sessionStart
            });
        }
    }
    
    function checkSuspiciousTiming() {
        // Check if requests have suspiciously regular intervals
        if (state.threatHistory.length < 5) return false;
        
        const intervals = [];
        for (let i = 1; i < state.threatHistory.length; i++) {
            intervals.push(state.threatHistory[i].timestamp - state.threatHistory[i-1].timestamp);
        }
        
        // Check for too-regular patterns (variance < 50ms)
        const avgInterval = intervals.reduce((a, b) => a + b, 0) / intervals.length;
        const variance = intervals.reduce((sum, interval) => sum + Math.pow(interval - avgInterval, 2), 0) / intervals.length;
        
        return variance < 50; // Very regular timing = bot
    }
    
    /**
     * Honeypot detection - immediate bot identification
     */
    function setupHoneypots() {
        CONFIG.HONEYPOT_PATHS.forEach(path => {
            createHoneypot(path);
        });
        
        // Hidden form honeypot
        createFormHoneypot();
        
        // CSS-based honeypots
        createCSSHoneypots();
    }
    
    function createHoneypot(path) {
        const honeypot = document.createElement('a');
        honeypot.href = path;
        honeypot.style.position = 'absolute';
        honeypot.style.left = '-9999px';
        honeypot.style.top = '-9999px';
        honeypot.style.visibility = 'hidden';
        honeypot.setAttribute('tabindex', '-1');
        
        honeypot.addEventListener('click', function(e) {
            e.preventDefault();
            
            // IMMEDIATE BLOCK - honeypot triggered
            reportThreat(CONFIG.SUSPICIOUS_PATTERNS.HONEYPOT_ACCESS, {
                honeypot_path: path,
                trigger_method: 'click',
                timestamp: Date.now(),
                IMMEDIATE_BLOCK: true
            });
            
            // Try to block immediately
            attemptImmediateBlock('Honeypot triggered: ' + path);
        });
        
        document.body.appendChild(honeypot);
    }
    
    function createFormHoneypot() {
        const honeyForm = document.createElement('form');
        honeyForm.style.position = 'absolute';
        honeyForm.style.left = '-9999px';
        honeyForm.style.top = '-9999px';
        honeyForm.style.visibility = 'hidden';
        
        const honeyInput = document.createElement('input');
        honeyInput.type = 'text';
        honeyInput.name = 'website';
        honeyInput.setAttribute('tabindex', '-1');
        
        honeyInput.addEventListener('input', function() {
            reportThreat(CONFIG.SUSPICIOUS_PATTERNS.HONEYPOT_ACCESS, {
                honeypot_type: 'form_field',
                field_name: 'website',
                IMMEDIATE_BLOCK: true
            });
            
            attemptImmediateBlock('Honeypot form filled');
        });
        
        honeyForm.appendChild(honeyInput);
        document.body.appendChild(honeyForm);
    }
    
    function createCSSHoneypots() {
        // Create CSS rules that are invisible to humans but visible to bots
        const style = document.createElement('style');
        style.textContent = `
            .seo-hidden { display: none; visibility: hidden; }
            .admin-link { position: absolute; left: -9999px; }
        `;
        document.head.appendChild(style);
        
        // Hidden admin link
        const adminLink = document.createElement('a');
        adminLink.href = '/admin-panel-secret/';
        adminLink.className = 'admin-link';
        adminLink.textContent = 'Admin Panel';
        
        adminLink.addEventListener('click', function(e) {
            e.preventDefault();
            reportThreat(CONFIG.SUSPICIOUS_PATTERNS.HONEYPOT_ACCESS, {
                honeypot_type: 'css_hidden_admin_link',
                IMMEDIATE_BLOCK: true
            });
            attemptImmediateBlock('CSS honeypot triggered');
        });
        
        document.body.appendChild(adminLink);
    }
    
    /**
     * Request pattern analysis
     */
    function setupRequestInterception() {
        // Intercept all outgoing requests for analysis
        const originalSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.send = function(data) {
            analyzeRequestPattern(this.method, this.url, data);
            return originalSend.apply(this, arguments);
        };
        
        // Monitor resource loading
        const observer = new PerformanceObserver((list) => {
            for (const entry of list.getEntries()) {
                if (entry.entryType === 'resource') {
                    analyzeResourceRequest(entry);
                }
            }
        });
        observer.observe({entryTypes: ['resource']});
    }
    
    function analyzeRequestPattern(method, url, data) {
        // Check for suspicious request patterns
        if (method === 'POST' && data && data.length > 10000) {
            reportThreat(CONFIG.SUSPICIOUS_PATTERNS.SUSPICIOUS_TIMING, {
                suspicious_pattern: 'large_post_request',
                method: method,
                data_size: data.length,
                url: url
            });
        }
    }
    
    function analyzeResourceRequest(entry) {
        // Check for resource scraping patterns
        if (entry.duration < 10 && entry.transferSize === 0) {
            // Very fast request with no data = potential scraping
            state.suspiciousScore += 5;
            
            if (state.suspiciousScore > 50) {
                reportThreat(CONFIG.SUSPICIOUS_PATTERNS.SUSPICIOUS_TIMING, {
                    pattern: 'resource_scraping',
                    suspicious_score: state.suspiciousScore,
                    resource_url: entry.name
                });
            }
        }
    }
    
    /**
     * Timing analysis for bot detection
     */
    function setupTimingAnalysis() {
        // Track page timing
        window.addEventListener('load', function() {
            const perfData = performance.timing;
            const loadTime = perfData.loadEventEnd - perfData.navigationStart;
            
            // Suspiciously fast interactions after page load
            setTimeout(function() {
                if (state.requestCount > 10 && state.mouseEvents === 0) {
                    reportThreat(CONFIG.SUSPICIOUS_PATTERNS.SUSPICIOUS_TIMING, {
                        pattern: 'fast_interaction_no_human',
                        load_time: loadTime,
                        requests_after_load: state.requestCount,
                        mouse_events: state.mouseEvents
                    });
                }
            }, 1000); // Check after 1 second
        });
    }
    
    /**
     * Background monitoring
     */
    function startBackgroundMonitoring() {
        setInterval(function() {
            // Check for sustained high activity
            if (state.requestCount > 30 && state.mouseEvents < 2) {
                reportThreat(CONFIG.SUSPICIOUS_PATTERNS.BOT_BEHAVIOR, {
                    sustained_activity: true,
                    requests: state.requestCount,
                    mouse_events: state.mouseEvents,
                    duration: Date.now() - state.sessionStart
                });
            }
            
            // Memory usage check (some bots leak memory)
            if (performance.memory && performance.memory.usedJSHeapSize > 50000000) { // 50MB
                state.suspiciousScore += 10;
            }
        }, 2000); // Every 2 seconds
    }
    
    /**
     * Threat reporting system
     */
    function reportThreat(threatType, data) {
        const threat = {
            type: threatType,
            timestamp: Date.now(),
            session_id: getSessionId(),
            user_agent: navigator.userAgent,
            screen_resolution: screen.width + 'x' + screen.height,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            language: navigator.language,
            data: data,
            client_ip: 'client_side_detection',
            source: 'client_side',
            confidence: calculateConfidence(threatType, data),
            immediate_block: data.IMMEDIATE_BLOCK || false
        };
        
        // Add to history
        state.threatHistory.push(threat);
        if (state.threatHistory.length > 100) {
            state.threatHistory = state.threatHistory.slice(-50); // Keep last 50
        }
        
        // Queue for reporting
        reportQueue.push(threat);
        
        console.warn('🚨 Threat Detected:', threat);
        
        // Immediate block for high-confidence threats
        if (threat.confidence >= 0.9 || threat.immediate_block) {
            attemptImmediateBlock('High confidence threat: ' + threatType);
        }
    }
    
    function calculateConfidence(threatType, data) {
        switch (threatType) {
            case CONFIG.SUSPICIOUS_PATTERNS.HONEYPOT_ACCESS:
                return 1.0; // 100% confidence
            case CONFIG.SUSPICIOUS_PATTERNS.RAPID_FIRE_REQUESTS:
                return Math.min(1.0, (data.rapid_requests || 0) / 10);
            case CONFIG.SUSPICIOUS_PATTERNS.HIGH_REQUEST_RATE:
                return Math.min(1.0, (data.requests_per_10sec || 0) / 100);
            case CONFIG.SUSPICIOUS_PATTERNS.BOT_BEHAVIOR:
                return Math.min(1.0, (data.suspicious_score || 0) / 100);
            default:
                return 0.6;
        }
    }
    
    function processReportQueue() {
        if (isReporting || reportQueue.length === 0) return;
        
        isReporting = true;
        const threats = reportQueue.splice(0, 10); // Send up to 10 at once
        
        // Send via Beacon API (non-blocking)
        if (navigator.sendBeacon) {
            const success = navigator.sendBeacon(
                CONFIG.THREAT_REPORT_ENDPOINT,
                JSON.stringify({
                    threats: threats,
                    batch_timestamp: Date.now(),
                    client_info: getClientInfo()
                })
            );
            
            if (!success) {
                // Fallback to fetch
                sendViaFetch(threats);
            }
        } else {
            sendViaFetch(threats);
        }
        
        isReporting = false;
    }
    
    function sendViaFetch(threats) {
        fetch(CONFIG.THREAT_REPORT_ENDPOINT, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                threats: threats,
                batch_timestamp: Date.now(),
                client_info: getClientInfo()
            }),
            keepalive: true
        }).catch(function(error) {
            console.warn('Failed to send threat report:', error);
            // Re-queue failed reports
            reportQueue = threats.concat(reportQueue);
        });
    }
    
    /**
     * Immediate blocking attempt
     */
    function attemptImmediateBlock(reason) {
        console.error('🛑 IMMEDIATE BLOCK TRIGGERED:', reason);
        
        // Try to notify server for immediate blocking
        if (navigator.sendBeacon) {
            navigator.sendBeacon(CONFIG.BLOCK_ENDPOINT, JSON.stringify({
                action: 'immediate_block',
                reason: reason,
                timestamp: Date.now(),
                client_info: getClientInfo(),
                threat_history: state.threatHistory.slice(-5) // Last 5 threats
            }));
        }
        
        // Client-side "blocking" - show warning and limit functionality
        showBlockingWarning(reason);
        limitClientFunctionality();
    }
    
    function showBlockingWarning(reason) {
        const warning = document.createElement('div');
        warning.style.cssText = `
            position: fixed;
            top: 10px;
            right: 10px;
            background: #ff4444;
            color: white;
            padding: 10px 15px;
            border-radius: 5px;
            z-index: 10000;
            font-family: Arial, sans-serif;
            font-size: 14px;
            max-width: 300px;
        `;
        warning.textContent = '⚠️ Suspicious activity detected. Please refresh the page.';
        document.body.appendChild(warning);
        
        setTimeout(() => {
            if (warning.parentNode) {
                warning.parentNode.removeChild(warning);
            }
        }, 5000);
    }
    
    function limitClientFunctionality() {
        // Introduce delays to slow down bot behavior
        const originalFetch = window.fetch;
        window.fetch = function(...args) {
            return new Promise(resolve => {
                setTimeout(() => {
                    resolve(originalFetch.apply(this, args));
                }, 2000 + Math.random() * 3000); // 2-5 second delay
            });
        };
    }
    
    /**
     * Utility functions
     */
    function getSessionId() {
        if (!window.ddosProtectionSessionId) {
            window.ddosProtectionSessionId = 'session_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
        }
        return window.ddosProtectionSessionId;
    }
    
    function getClientInfo() {
        return {
            user_agent: navigator.userAgent,
            screen_resolution: screen.width + 'x' + screen.height,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            language: navigator.language,
            cookie_enabled: navigator.cookieEnabled,
            online: navigator.onLine,
            platform: navigator.platform,
            hardware_concurrency: navigator.hardwareConcurrency,
            memory: performance.memory ? {
                used: performance.memory.usedJSHeapSize,
                total: performance.memory.totalJSHeapSize,
                limit: performance.memory.jsHeapSizeLimit
            } : null
        };
    }
    
    function cleanupState() {
        // Reset counters periodically
        if (Date.now() - state.lastReset > 60000) { // 1 minute
            state.requestCount = Math.floor(state.requestCount / 2); // Gradual decay
            state.suspiciousScore = Math.floor(state.suspiciousScore / 2);
            state.rapidRequestCount = 0;
        }
        
        // Limit threat history size
        if (state.threatHistory.length > 200) {
            state.threatHistory = state.threatHistory.slice(-100);
        }
    }
    
    // Initialize protection when DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initializeProtection);
    } else {
        initializeProtection();
    }
    
    // Global access for debugging (remove in production)
    if (typeof window !== 'undefined') {
        window.ddosProtection = {
            getState: () => state,
            getConfig: () => CONFIG,
            reportThreat: reportThreat,
            version: '1.0.0'
        };
    }
    
})();
