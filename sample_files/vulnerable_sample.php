-- SQL Injection vulnerable example (rule-based scanner demo)
<?php
$username = $_GET['username'];
$password = $_POST['password'];
$query = "SELECT * FROM users WHERE username = '" . $username . "' AND password='" . $password . "'";
$result = mysqli_query($conn, $query);
?>
