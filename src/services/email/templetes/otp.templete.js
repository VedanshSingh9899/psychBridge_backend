export function otpTemplate(username, otp) {
  username = String(username)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");

  otp = String(otp)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");

  return `
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Email Verification - Takshshila</title>

<style>
*{
margin:0;
padding:0;
box-sizing:border-box;
font-family:Arial,sans-serif;
}

body{
background:#f5f5f5;
padding:20px;
}

.email-container{
max-width:600px;
margin:auto;
background:#fff;
border-radius:8px;
overflow:hidden;
box-shadow:0 4px 12px rgba(0,0,0,.1);
}

.header{
background:linear-gradient(135deg,#1bb9f8,#d7fd4f);
padding:25px;
text-align:center;
color:white;
font-size:24px;
font-weight:bold;
}

.content{
padding:30px;
line-height:1.6;
color:#333;
}

.user-name{
font-weight:bold;
color:#1a3a8f;
}

.otp-container{
background:#f0f6ff;
padding:15px;
margin:25px 0;
border-radius:4px;
}

.otp-code{
text-align:center;
font-size:28px;
font-weight:bold;
letter-spacing:4px;
font-family:Courier New,monospace;
color:#1a3a8f;
}

.support{
margin-top:30px;
padding-top:20px;
border-top:1px solid #eee;
}

.contact{
margin-top:15px;
padding:12px;
background:#f9f9f9;
}

.footer{
background:#f0f0f0;
padding:20px;
text-align:center;
font-size:12px;
color:#666;
}
</style>

</head>

<body>

<div class="email-container">

<div class="header">
Takshshila
</div>

<div class="content">

<p>Hello there,</p>

<p>Enter this code within the next 5 minutes to complete your sign-up.</p>

<br>

<p>Dear <span class="user-name">${username}</span>,</p>

<p>Your email verification OTP is</p>

<div class="otp-container">
<div class="otp-code">${otp}</div>
</div>

<div class="support">

<p>
If you did not request this email, simply ignore it.
</p>

<div class="contact">
Email: support@takshshila.com
</div>

<p>Takshshila Team</p>

</div>

</div>

<div class="footer">
© 2026 Takshshila. All rights reserved.
</div>

</div>

</body>
</html>
`;
}