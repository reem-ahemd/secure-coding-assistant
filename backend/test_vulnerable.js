
const userInput = document.getElementById("username").value;

// Vulnerable: Cross-Site Scripting (XSS)
function displayUserInput() {
    document.getElementById("output").innerHTML = userInput;
}
