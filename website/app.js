// DDoS Guard Website JavaScript
// Handles signup, login, and customer interactions

const API_BASE_URL = 'http://localhost:8000/api/v1';

// Modal functionality
function showSignup() {
    document.getElementById('signup-modal').classList.remove('hidden');
}

function closeSignup() {
    document.getElementById('signup-modal').classList.add('hidden');
}

function closeLogin() {
    document.getElementById('login-modal').classList.add('hidden');
}

function closeContact() {
    document.getElementById('contact-modal').classList.add('hidden');
}

function showLogin() {
    document.getElementById('login-modal').classList.remove('hidden');
}

function showDemo() {
    // Open demo in new window
    window.open('http://localhost:5000', '_blank');
}

function contactSales() {
    document.getElementById('contact-modal').classList.remove('hidden');
}

function signup(plan) {
    // Set the plan in the form
    document.getElementById('plan').value = plan;
    showSignup();
}

// Handle login form submission
async function submitLogin(event) {
    event.preventDefault();
    
    const form = event.target;
    const submitButton = form.querySelector('button[type="submit"]');
    const originalText = submitButton.textContent;
    
    // Show loading state
    submitButton.textContent = 'Signing In...';
    submitButton.disabled = true;
    
    try {
        const formData = {
            email: document.getElementById('login-email').value,
            password: document.getElementById('login-password').value
        };
        
        // Call API to authenticate
        const response = await fetch(`${API_BASE_URL}/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(formData)
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const result = await response.json();
        
        // Store auth token
        localStorage.setItem('ddos_guard_token', result.token);
        localStorage.setItem('ddos_guard_customer_id', result.customer_id);
        
        // Show success and redirect to dashboard
        showSuccessMessage({ message: 'Login successful! Redirecting to dashboard...' });
        setTimeout(() => {
            closeLogin();
            showDashboard();
        }, 1500);
        
    } catch (error) {
        console.error('Login error:', error);
        showErrorMessage('Invalid email or password. Please try again.');
    } finally {
        // Restore button state
        submitButton.textContent = originalText;
        submitButton.disabled = false;
    }
}

// Handle contact form submission
async function submitContact(event) {
    event.preventDefault();
    
    const form = event.target;
    const submitButton = form.querySelector('button[type="submit"]');
    const originalText = submitButton.textContent;
    
    // Show loading state
    submitButton.textContent = 'Sending...';
    submitButton.disabled = true;
    
    try {
        const formData = {
            name: document.getElementById('contact-name').value,
            email: document.getElementById('contact-email').value,
            company: document.getElementById('contact-company').value,
            message: document.getElementById('contact-message').value,
            subject: document.getElementById('contact-subject').value
        };
        
        // Call API to send contact message
        const response = await fetch(`${API_BASE_URL}/contact`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(formData)
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        // Show success message
        showSuccessMessage({ message: 'Thank you for your message! We\'ll get back to you within 24 hours.' });
        closeContact();
        form.reset();
        
    } catch (error) {
        console.error('Contact form error:', error);
        showErrorMessage('Failed to send message. Please try again or contact us directly.');
    } finally {
        // Restore button state
        submitButton.textContent = originalText;
        submitButton.disabled = false;
    }
}

// Handle signup form submission
async function submitSignup(event) {
    event.preventDefault();
    
    const form = event.target;
    const submitButton = form.querySelector('button[type=\"submit\"]');
    const originalText = submitButton.textContent;
    
    // Show loading state
    submitButton.textContent = 'Creating Account...';
    submitButton.disabled = true;
    
    try {
        const formData = {
            name: document.getElementById('company-name').value,
            email: document.getElementById('email').value,
            website: document.getElementById('website').value,
            plan: document.getElementById('plan').value
        };
        
        // Call API to create customer
        const response = await fetch(`${API_BASE_URL}/customers`, {\n            method: 'POST',\n            headers: {\n                'Content-Type': 'application/json',\n            },\n            body: JSON.stringify(formData)\n        });\n        \n        if (!response.ok) {\n            throw new Error(`HTTP error! status: ${response.status}`);\n        }\n        \n        const result = await response.json();\n        \n        // Store API key (in production, handle this more securely)\n        localStorage.setItem('ddos_guard_api_key', result.api_key);\n        localStorage.setItem('ddos_guard_customer_id', result.customer_id);\n        \n        // Show success message\n        showSuccessMessage(result);\n        \n    } catch (error) {\n        console.error('Signup error:', error);\n        showErrorMessage('Failed to create account. Please try again.');\n    } finally {\n        // Restore button state\n        submitButton.textContent = originalText;\n        submitButton.disabled = false;\n    }\n}\n\n// Show success message after signup\nfunction showSuccessMessage(result) {\n    closeSignup();\n    \n    const message = `\n        <div class=\"fixed inset-0 bg-black bg-opacity-50 z-50 flex items-center justify-center\">\n            <div class=\"bg-white rounded-lg p-8 max-w-lg w-full mx-4\">\n                <div class=\"text-center\">\n                    <div class=\"text-green-500 text-5xl mb-4\">\n                        <i class=\"fas fa-check-circle\"></i>\n                    </div>\n                    <h2 class=\"text-2xl font-bold text-gray-900 mb-4\">Account Created Successfully!</h2>\n                    <p class=\"text-gray-600 mb-6\">\n                        Welcome to DDoS Guard! Your account has been created with the ${result.plan} plan.\n                    </p>\n                    <div class=\"bg-gray-100 p-4 rounded-lg mb-6\">\n                        <p class=\"text-sm text-gray-700 mb-2\"><strong>Customer ID:</strong> ${result.customer_id}</p>\n                        <p class=\"text-sm text-gray-700 mb-2\"><strong>API Key:</strong> <code class=\"bg-white px-2 py-1 rounded text-xs\">${result.api_key}</code></p>\n                        <p class=\"text-xs text-gray-500\">Save this API key - you'll need it for integration!</p>\n                    </div>\n                    <div class=\"flex space-x-4\">\n                        <button onclick=\"closeSuccessMessage(); showDashboard()\" class=\"flex-1 bg-blue-600 text-white py-3 rounded-lg font-semibold hover:bg-blue-700\">\n                            Go to Dashboard\n                        </button>\n                        <button onclick=\"closeSuccessMessage(); showIntegrationGuide()\" class=\"flex-1 border border-blue-600 text-blue-600 py-3 rounded-lg font-semibold hover:bg-blue-50\">\n                            Integration Guide\n                        </button>\n                    </div>\n                </div>\n            </div>\n        </div>\n    `;\n    \n    document.body.insertAdjacentHTML('beforeend', message);\n}\n\n// Show error message\nfunction showErrorMessage(message) {\n    const errorDiv = document.createElement('div');\n    errorDiv.className = 'fixed top-4 right-4 bg-red-500 text-white px-6 py-3 rounded-lg shadow-lg z-50';\n    errorDiv.innerHTML = `\n        <div class=\"flex items-center\">\n            <i class=\"fas fa-exclamation-triangle mr-2\"></i>\n            ${message}\n        </div>\n    `;\n    \n    document.body.appendChild(errorDiv);\n    \n    // Remove after 5 seconds\n    setTimeout(() => {\n        errorDiv.remove();\n    }, 5000);\n}\n\nfunction closeSuccessMessage() {\n    const successMessage = document.querySelector('.fixed.inset-0');\n    if (successMessage) {\n        successMessage.remove();\n    }\n}\n\nfunction showDashboard() {\n    // Redirect to customer dashboard\n    const customerId = localStorage.getItem('ddos_guard_customer_id');\n    window.open(`dashboard.html?customer_id=${customerId}`, '_blank');\n}\n\nfunction showIntegrationGuide() {\n    // Show integration guide modal or redirect\n    window.open('integration-guide.html', '_blank');\n}\n\n// Animate statistics on page load\nfunction animateStats() {\n    const animateNumber = (element, target, duration = 2000) => {\n        const start = 0;\n        const increment = target / (duration / 16);\n        let current = start;\n        \n        const timer = setInterval(() => {\n            current += increment;\n            if (current >= target) {\n                element.textContent = target;\n                clearInterval(timer);\n            } else {\n                if (target > 1000000) {\n                    element.textContent = (current / 1000000).toFixed(1) + 'M+';\n                } else if (target > 1000) {\n                    element.textContent = (current / 1000).toFixed(1) + 'K+';\n                } else {\n                    element.textContent = Math.floor(current);\n                }\n            }\n        }, 16);\n    };\n    \n    // Animate stats when they come into view\n    const observer = new IntersectionObserver((entries) => {\n        entries.forEach((entry) => {\n            if (entry.isIntersecting) {\n                const element = entry.target;\n                const targetText = element.textContent;\n                \n                if (targetText.includes('2.3M+')) {\n                    animateNumber(element, 2300000);\n                } else if (targetText.includes('500+')) {\n                    animateNumber(element, 500);\n                } else if (targetText.includes('99.9%')) {\n                    let current = 0;\n                    const timer = setInterval(() => {\n                        current += 0.1;\n                        element.textContent = current.toFixed(1) + '%';\n                        if (current >= 99.9) {\n                            clearInterval(timer);\n                        }\n                    }, 20);\n                }\n                \n                observer.unobserve(element);\n            }\n        });\n    });\n    \n    document.querySelectorAll('[id^=\"stats-\"]').forEach((el) => {\n        observer.observe(el);\n    });\n}\n\n// Load real-time service statistics\nasync function loadServiceStats() {\n    try {\n        const response = await fetch(`${API_BASE_URL}/status`);\n        if (response.ok) {\n            const stats = await response.json();\n            \n            // Update stats if available\n            if (stats.attacks_blocked_today !== undefined) {\n                const attacksEl = document.getElementById('stats-attacks');\n                if (stats.attacks_blocked_today > 1000) {\n                    attacksEl.textContent = (stats.attacks_blocked_today / 1000).toFixed(1) + 'K+';\n                } else {\n                    attacksEl.textContent = stats.attacks_blocked_today + '+';\n                }\n            }\n            \n            if (stats.protected_domains !== undefined) {\n                document.getElementById('stats-customers').textContent = stats.protected_domains + '+';\n            }\n        }\n    } catch (error) {\n        console.log('Could not load real-time stats:', error);\n        // Fall back to static stats\n    }\n}\n\n// Smooth scrolling for navigation links\ndocument.addEventListener('DOMContentLoaded', () => {\n    // Add smooth scrolling to navigation links\n    document.querySelectorAll('a[href^=\"#\"]').forEach(anchor => {\n        anchor.addEventListener('click', function (e) {\n            e.preventDefault();\n            const target = document.querySelector(this.getAttribute('href'));\n            if (target) {\n                target.scrollIntoView({\n                    behavior: 'smooth',\n                    block: 'start'\n                });\n            }\n        });\n    });\n    \n    // Initialize animations and load stats\n    animateStats();\n    loadServiceStats();\n    \n    // Close modal when clicking outside\n    document.getElementById('signup-modal').addEventListener('click', (e) => {\n        if (e.target === e.currentTarget) {\n            closeSignup();\n        }\n    });\n    \n    // Handle escape key to close modal\n    document.addEventListener('keydown', (e) => {\n        if (e.key === 'Escape') {\n            closeSignup();\n        }\n    });\n});\n\n// Add some interactivity to pricing cards\ndocument.addEventListener('DOMContentLoaded', () => {\n    const pricingCards = document.querySelectorAll('#pricing .bg-gray-50, #pricing .bg-blue-600, #pricing .bg-gray-900');\n    \n    pricingCards.forEach(card => {\n        card.addEventListener('mouseenter', () => {\n            card.style.transform = 'translateY(-5px)';\n            card.style.transition = 'transform 0.3s ease';\n        });\n        \n        card.addEventListener('mouseleave', () => {\n            card.style.transform = 'translateY(0)';\n        });\n    });\n});
