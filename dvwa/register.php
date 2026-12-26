<?php
session_start();
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';
$email = $_POST['email'] ?? '';
$errorHtml = '';
$successHtml = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $username !== '' && $password !== '' && $email !== '') {
    $conn = new mysqli('db', 'root', 'password', 'dvwa');
    if ($conn->connect_error) {
        $errorHtml = '<div class="alert-error">&#10007; Database connection failed.</div>';
    } else {
        // VULNERABLE: Direct string concatenation → SQL Injection
        $checkQuery = "SELECT id FROM users WHERE username = '" . $username . "'";
        $check = $conn->query($checkQuery);
        
        if ($check && $check->num_rows > 0) {
            $errorHtml = '<div class="alert-error">&#10007; Username already taken. Try a different one.</div>';
        } else {
            $passHash = md5($password);
            $query = "INSERT INTO users (username, email, password, role) VALUES ('" . $username . "', '" . $email . "', '" . $passHash . "', 'user')";
            
            if ($conn->query($query)) {
                $successHtml = '<div class="alert-success">&#10003; Account created! <a href="/login.php" style="color:var(--success); font-weight:700;">Login now →</a></div>';
            } else {
                $errorHtml = '<div class="alert-error">&#10007; Registration failed: ' . htmlspecialchars($conn->error) . '</div>';
            }
        }
        $conn->close();
    }
}

$PAGE_CONTENT = <<<HTML
<div class="auth-wrap">
    <div class="auth-card">
        <div class="auth-icon">👤</div>
        <h1 class="auth-title">Join HackOps</h1>
        <p class="auth-sub">Create your operator account</p>
        {$errorHtml}
        {$successHtml}
        <form method="POST" class="auth-form">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" placeholder="Pick a callsign" required autocomplete="username">
            </div>
            <div class="form-group">
                <label>Email Address</label>
                <input type="email" name="email" placeholder="operator@hackops.io" required autocomplete="email">
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="••••••••" required autocomplete="new-password">
            </div>
            <button type="submit" class="btn auth-btn">Create Account →</button>
        </form>
        <p class="auth-link">Already registered? <a href="/login.php">Access Terminal</a></p>
    </div>
</div>
HTML;

include '/app/templates/app_template.php';
?>