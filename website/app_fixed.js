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
    const submitButton = form.querySelector('button[type="submit"]');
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
        const response = await fetch(`${API_BASE_URL}/customers`, {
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
        
        // Store API key (in production, handle this more securely)
        localStorage.setItem('ddos_guard_api_key', result.api_key);
        localStorage.setItem('ddos_guard_customer_id', result.customer_id);
        
        // Show success message
        showSuccessMessage(result);
        
    } catch (error) {
        console.error('Signup error:', error);
        showErrorMessage('Failed to create account. Please try again.');
    } finally {
        // Restore button state
        submitButton.textContent = originalText;
        submitButton.disabled = false;
    }
}

// Show success message after signup
function showSuccessMessage(result) {
    closeSignup();
    
    const message = `
        <div class="fixed inset-0 bg-black bg-opacity-50 z-50 flex items-center justify-center">
            <div class="bg-white rounded-lg p-8 max-w-lg w-full mx-4">
                <div class="text-center">
                    <div class="text-green-500 text-5xl mb-4">
                        <i class="fas fa-check-circle"></i>
                    </div>
                    <h2 class="text-2xl font-bold text-gray-900 mb-4">Account Created Successfully!</h2>
                    <p class="text-gray-600 mb-6">
                        Welcome to DDoS Guard! Your account has been created with the ${result.plan} plan.
                    </p>
                    <div class="bg-gray-100 p-4 rounded-lg mb-6">
                        <p class="text-sm text-gray-700 mb-2"><strong>Customer ID:</strong> ${result.customer_id}</p>
                        <p class="text-sm text-gray-700 mb-2"><strong>API Key:</strong> <code class="bg-white px-2 py-1 rounded text-xs">${result.api_key}</code></p>
                        <p class="text-xs text-gray-500">Save this API key - you'll need it for integration!</p>
                    </div>
                    <div class="flex space-x-4">
                        <button onclick="closeSuccessMessage(); showDashboard()" class="flex-1 bg-blue-600 text-white py-3 rounded-lg font-semibold hover:bg-blue-700">
                            Go to Dashboard
                        </button>
                        <button onclick="closeSuccessMessage(); showIntegrationGuide()" class="flex-1 border border-blue-600 text-blue-600 py-3 rounded-lg font-semibold hover:bg-blue-50">
                            Integration Guide
                        </button>
                    </div>
                </div>
            </div>
        </div>
    `;
    
    document.body.insertAdjacentHTML('beforeend', message);
}

// Show error message
function showErrorMessage(message) {
    const errorDiv = document.createElement('div');
    errorDiv.className = 'fixed top-4 right-4 bg-red-500 text-white px-6 py-3 rounded-lg shadow-lg z-50';
    errorDiv.innerHTML = `
        <div class="flex items-center">
            <i class="fas fa-exclamation-triangle mr-2"></i>
            ${message}
        </div>
    `;
    
    document.body.appendChild(errorDiv);
    
    // Remove after 5 seconds
    setTimeout(() => {
        errorDiv.remove();
    }, 5000);
}

function closeSuccessMessage() {
    const successMessage = document.querySelector('.fixed.inset-0');
    if (successMessage) {
        successMessage.remove();
    }
}

function showDashboard() {
    // Redirect to customer dashboard
    const customerId = localStorage.getItem('ddos_guard_customer_id');
    window.open(`dashboard.html?customer_id=${customerId}`, '_blank');
}

function showIntegrationGuide() {
    // Show integration guide modal or redirect
    window.open('integration-guide.html', '_blank');
}

// Animate statistics on page load
function animateStats() {
    const animateNumber = (element, target, duration = 2000) => {
        const start = 0;
        const increment = target / (duration / 16);
        let current = start;
        
        const timer = setInterval(() => {
            current += increment;
            if (current >= target) {
                element.textContent = target;
                clearInterval(timer);
            } else {
                if (target > 1000000) {
                    element.textContent = (current / 1000000).toFixed(1) + 'M+';
                } else if (target > 1000) {
                    element.textContent = (current / 1000).toFixed(1) + 'K+';
                } else {
                    element.textContent = Math.floor(current);
                }
            }
        }, 16);
    };
    
    // Animate stats when they come into view
    const observer = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
            if (entry.isIntersecting) {
                const element = entry.target;
                const targetText = element.textContent;
                
                if (targetText.includes('2.3M+')) {
                    animateNumber(element, 2300000);
                } else if (targetText.includes('500+')) {
                    animateNumber(element, 500);
                } else if (targetText.includes('99.9%')) {
                    let current = 0;
                    const timer = setInterval(() => {
                        current += 0.1;
                        element.textContent = current.toFixed(1) + '%';
                        if (current >= 99.9) {
                            clearInterval(timer);
                        }
                    }, 20);
                }
                
                observer.unobserve(element);
            }
        });
    });
    
    document.querySelectorAll('[id^="stats-"]').forEach((el) => {
        observer.observe(el);
    });
}

// Load real-time service statistics
async function loadServiceStats() {
    try {
        const response = await fetch(`${API_BASE_URL}/status`);
        if (response.ok) {
            const stats = await response.json();
            
            // Update stats if available
            if (stats.attacks_blocked_today !== undefined) {
                const attacksEl = document.getElementById('stats-attacks');
                if (stats.attacks_blocked_today > 1000) {
                    attacksEl.textContent = (stats.attacks_blocked_today / 1000).toFixed(1) + 'K+';
                } else {
                    attacksEl.textContent = stats.attacks_blocked_today + '+';
                }
            }
            
            if (stats.protected_domains !== undefined) {
                document.getElementById('stats-customers').textContent = stats.protected_domains + '+';
            }
        }
    } catch (error) {
        console.log('Could not load real-time stats:', error);
        // Fall back to static stats
    }
}

// Smooth scrolling for navigation links
document.addEventListener('DOMContentLoaded', () => {
    // Add smooth scrolling to navigation links
    document.querySelectorAll('a[href^="#"]').forEach(anchor => {
        anchor.addEventListener('click', function (e) {
            e.preventDefault();
            const target = document.querySelector(this.getAttribute('href'));
            if (target) {
                target.scrollIntoView({
                    behavior: 'smooth',
                    block: 'start'
                });
            }
        });
    });
    
    // Initialize animations and load stats
    animateStats();
    loadServiceStats();
    
    // Close modals when clicking outside
    document.getElementById('signup-modal').addEventListener('click', (e) => {
        if (e.target === e.currentTarget) {
            closeSignup();
        }
    });
    
    document.getElementById('login-modal').addEventListener('click', (e) => {
        if (e.target === e.currentTarget) {
            closeLogin();
        }
    });
    
    document.getElementById('contact-modal').addEventListener('click', (e) => {
        if (e.target === e.currentTarget) {
            closeContact();
        }
    });
    
    // Handle escape key to close modals
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeSignup();
            closeLogin();
            closeContact();
        }
    });
});

// Add some interactivity to pricing cards
document.addEventListener('DOMContentLoaded', () => {
    const pricingCards = document.querySelectorAll('#pricing .bg-gray-50, #pricing .bg-blue-600, #pricing .bg-gray-900');
    
    pricingCards.forEach(card => {
        card.addEventListener('mouseenter', () => {
            card.style.transform = 'translateY(-5px)';
            card.style.transition = 'transform 0.3s ease';
        });
        
        card.addEventListener('mouseleave', () => {
            card.style.transform = 'translateY(0)';
        });
    });
});