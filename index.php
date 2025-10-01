<?php
// ================= Database Connection =================
$conn = new mysqli("localhost", "root", "", "secure_app");
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

$message = "";

// ================= Registration Logic =================
if (isset($_POST['register'])) {
    // Sanitize input
    $username = htmlspecialchars(trim($_POST['username']));
    $email    = filter_var(trim($_POST['email']), FILTER_SANITIZE_EMAIL);
    $password = trim($_POST['password']);

    $errors = [];

    // Validation
    if (empty($username)) {
        $errors[] = "Username is required.";
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = "Invalid email format.";
    }
    if (strlen($password) < 6) {
        $errors[] = "Password must be at least 6 characters long.";
    }

    // If valid, insert with hashed password
    if (empty($errors)) {
        $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

        $stmt = $conn->prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)");
        $stmt->bind_param("sss", $username, $email, $hashedPassword);

        if ($stmt->execute()) {
            $message = "<p style='color:green;'>✅ Registration successful! You can now log in.</p>";
        } else {
            $message = "<p style='color:red;'>❌ Error: " . $stmt->error . "</p>";
        }
        $stmt->close();
    } else {
        foreach ($errors as $e) {
            $message .= "<p style='color:red;'>⚠ $e</p>";
        }
    }
}

// ================= Login Logic =================
if (isset($_POST['login'])) {
    $email    = filter_var(trim($_POST['email']), FILTER_SANITIZE_EMAIL);
    $password = trim($_POST['password']);

    $stmt = $conn->prepare("SELECT id, username, password FROM users WHERE email=?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows == 1) {
        $user = $result->fetch_assoc();

        // Verify password
        if (password_verify($password, $user['password'])) {
            $message = "<p style='color:green;'>✅ Welcome, " . htmlspecialchars($user['username']) . "!</p>";
        } else {
            $message = "<p style='color:red;'>❌ Invalid password.</p>";
        }
    } else {
        $message = "<p style='color:red;'>❌ No account found with this email.</p>";
    }
    $stmt->close();
}
?>
<!DOCTYPE html>
<html>
<head>
    <title>Secure App - Register & Login</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 500px;
            margin: 30px auto;
            background: #f9f9f9;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 0 8px #ccc;
        }
        h2 {
            color: #333;
            border-bottom: 2px solid #555;
            padding-bottom: 5px;
        }
        form {
            margin-bottom: 25px;
            background: #fff;
            padding: 15px;
            border-radius: 6px;
            box-shadow: 0 0 5px #ddd;
        }
        input[type="text"], input[type="email"], input[type="password"] {
            padding: 6px;
            width: 95%;
            margin: 6px 0 12px 0;
            border: 1px solid #ccc;
            border-radius: 4px;
            font-size: 14px;
        }
        input[type="submit"] {
            background-color: #4CAF50;
            color: white;
            padding: 8px 16px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 14px;
        }
        input[type="submit"]:hover {
            background-color: #45a049;
        }
        .message {
            margin-top: 15px;
            font-weight: bold;
        }
    </style>
</head>
<body>

<h2>User Registration</h2>
<form method="post">
    Username: <input type="text" name="username" required><br>
    Email: <input type="email" name="email" required><br>
    Password: <input type="password" name="password" required><br>
    <input type="submit" name="register" value="Register">
</form>

<h2>User Login</h2>
<form method="post">
    Email: <input type="email" name="email" required><br>
    Password: <input type="password" name="password" required><br>
    <input type="submit" name="login" value="Login">
</form>

<div class="message"><?php echo $message; ?></div>

</body>
</html>
