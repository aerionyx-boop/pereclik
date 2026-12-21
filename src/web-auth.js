"use strict";

const passwordToggle = document.getElementById("show-auth-password");
const passwordFields = document.querySelectorAll('#login-form input[type="password"]');

function updatePasswordVisibility() {
    const type = passwordToggle.checked ? "text" : "password";
    for (const field of passwordFields)
        field.type = type;
}

passwordToggle.addEventListener("change", updatePasswordVisibility);
document.getElementById("auth-password-toggle").hidden = false;
updatePasswordVisibility();
