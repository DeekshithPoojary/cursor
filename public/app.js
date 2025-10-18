function select(el) { return document.querySelector(el); }
function show(el) { el.classList.remove('hidden'); }
function hide(el) { el.classList.add('hidden'); }
function setError(input, message) {
  const err = document.querySelector(`.error[data-error-for="${input.id}"]`);
  if (err) err.textContent = message || '';
}

function passwordComplexEnough(pw) {
  return /[A-Z]/.test(pw) && /[a-z]/.test(pw) && /[0-9]/.test(pw) && /[^A-Za-z0-9]/.test(pw);
}

async function api(path, data) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify(data)
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw json;
  return json;
}

window.addEventListener('DOMContentLoaded', () => {
  const loginTab = select('#tab-login');
  const registerTab = select('#tab-register');
  const loginForm = select('#login-form');
  const registerForm = select('#register-form');

  loginTab.addEventListener('click', () => {
    loginTab.classList.add('active');
    registerTab.classList.remove('active');
    show(loginForm); hide(registerForm);
  });
  registerTab.addEventListener('click', () => {
    registerTab.classList.add('active');
    loginTab.classList.remove('active');
    show(registerForm); hide(loginForm);
  });

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const identifier = select('#login-identifier');
    const password = select('#login-password');

    setError(identifier, ''); setError(password, '');

    const idVal = identifier.value.trim();
    if (idVal.length < 1) { setError(identifier, 'Email or username is required'); return; }
    if (password.value.length < 1) { setError(password, 'Password is required'); return; }

    select('#login-result').textContent = '';
    try {
      const data = await api('/api/login', { emailOrUsername: idVal, password: password.value });
      select('#login-result').textContent = `Logged in as ${data.user.username}`;
      window.location.href = '/dashboard.html';
    } catch (err) {
      select('#login-result').textContent = err.error || 'Login failed';
    }
  });

  registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = select('#reg-email');
    const username = select('#reg-username');
    const password = select('#reg-password');
    const confirm = select('#reg-confirm');

    setError(email, ''); setError(username, ''); setError(password, ''); setError(confirm, '');

    const emailVal = email.value.trim();
    const usernameVal = username.value.trim();
    const pwVal = password.value;
    const confirmVal = confirm.value;

    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailVal)) { setError(email, 'Invalid email'); return; }
    if (!/^[A-Za-z0-9_]{3,50}$/.test(usernameVal)) { setError(username, '3-50 chars, letters/numbers/_ only'); return; }
    if (pwVal.length < 8) { setError(password, 'Password must be at least 8 characters'); return; }
    if (!passwordComplexEnough(pwVal)) { setError(password, 'Include upper, lower, number, special'); return; }
    if (pwVal.toLowerCase().includes(usernameVal.toLowerCase())) { setError(password, 'Password must not contain username'); return; }
    if (pwVal === emailVal) { setError(password, 'Password must not equal email'); return; }
    if (pwVal !== confirmVal) { setError(confirm, 'Passwords do not match'); return; }

    select('#register-result').textContent = '';
    try {
      const data = await api('/api/register', { email: emailVal, username: usernameVal, password: pwVal, confirmPassword: confirmVal });
      select('#register-result').textContent = `Registered as ${data.user.username}`;
      window.location.href = '/dashboard.html';
    } catch (err) {
      const d = err.details || [];
      for (const detail of d) {
        const path = Array.isArray(detail.path) ? detail.path[0] : detail.path;
        const msg = detail.message || err.error;
        if (path === 'email') setError(email, msg);
        if (path === 'username') setError(username, msg);
        if (path === 'password') setError(password, msg);
        if (path === 'confirmPassword') setError(confirm, msg);
      }
      if (err && err.details && (err.details.emailTaken || err.details.usernameTaken)) {
        if (err.details.emailTaken) setError(email, 'Email already taken');
        if (err.details.usernameTaken) setError(username, 'Username already taken');
      }
      if (!err || !err.error) select('#register-result').textContent = 'Registration failed';
    }
  });
});
