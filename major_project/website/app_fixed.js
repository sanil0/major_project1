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

function showLogin() {
    alert('Login functionality coming soon!');
}

function showDemo() {
    window.open('http://localhost:5000', '_blank');
}

function contactSales() {
    alert('Sales contact form coming soon!');
}

function signup(plan) {
    document.getElementById('plan').value = plan;
    showSignup();
}

// Handle signup form submission
async function submitSignup(event) {
    event.preventDefault();
    
    const form = event.target;
    const submitButton = form.querySelector('button[type="submit"]');
    const originalText = submitButton.textContent;
    
    submitButton.textContent = 'Creating Account...';
    submitButton.disabled = true;
    
    try {
        const formData = {
            name: document.getElementById('company-name').value,
            email: document.getElementById('email').value,
            website: document.getElementById('website').value,
            plan: document.getElementById('plan').value
        };
        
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
        
        localStorage.setItem('ddos_guard_api_key', result.api_key);
        localStorage.setItem('ddos_guard_customer_id', result.customer_id);
        
        showSuccessMessage(result);
        
    } catch (error) {
        console.error('Signup error:', error);
        showErrorMessage('Failed to create account. Please try again.');
    } finally {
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
    const customerId = localStorage.getItem('ddos_guard_customer_id');
    window.open(`dashboard.html?customer_id=${customerId}`, '_blank');
}

function showIntegrationGuide() {
    window.open('integration-guide.html', '_blank');
}

// Load real-time service statistics
async function loadServiceStats() {
    try {
        const response = await fetch(`${API_BASE_URL}/status`);
        if (response.ok) {
            const stats = await response.json();
            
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
    }
}

// Initialize page
document.addEventListener('DOMContentLoaded', () => {
    // Smooth scrolling for navigation links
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
    
    // Load real-time stats
    loadServiceStats();
    
    // Close modal when clicking outside
    document.getElementById('signup-modal').addEventListener('click', (e) => {
        if (e.target === e.currentTarget) {
            closeSignup();
        }
    });
    
    // Handle escape key to close modal
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeSignup();
        }
    });
    
    // Add hover effects to pricing cards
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
