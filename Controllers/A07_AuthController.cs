using Microsoft.AspNetCore.Mvc;
using OWASPDemo.Data;
using OWASPDemo.Models;

namespace OWASPDemo.Controllers;

public class A07_AuthController : Controller
{
    private readonly AppDbContext _db;

    public A07_AuthController(AppDbContext db) => _db = db;

    public IActionResult Index() => View(new LoginViewModel());

    // VULNERABLE: No lockout, no BCrypt, plaintext password comparison, weak session
    [HttpPost]
    public IActionResult VulnerableLogin(LoginViewModel vm)
    {
        vm.IsVulnerable = true;
        var user = _db.Users.FirstOrDefault(u => u.Username == vm.Username);

        if (user != null && user.PasswordPlain == vm.Password)
        {
            // VULNERABLE: Predictable session — just sets username in session without regeneration
            HttpContext.Session.SetString("VulnUser", user.Username);
            HttpContext.Session.SetInt32("VulnUserId", user.Id);
            // No lockout tracking, session fixation possible, no 2FA
            vm.Success = true;
            vm.LoggedInUser = user;
            vm.Message = $"Logged in as {user.Username} (Role: {user.Role}) — no lockout, plaintext comparison!";
        }
        else
        {
            // VULNERABLE: Reveals whether username exists
            vm.Message = user == null
                ? "Username does not exist."
                : "Wrong password. Try again.";
        }
        return View("Index", vm);
    }

    // AUTHENTICATED-ONLY: Only accessible if a valid session exists (user logged in via VulnerableLogin).
    // Anyone without the .AspNetCore.Session cookie / session is refused (HTTP 401).
    [HttpGet]
    public IActionResult Profile()
    {
        var userId = HttpContext.Session.GetInt32("VulnUserId");
        var username = HttpContext.Session.GetString("VulnUser");
        var vm = new AuthProfileViewModel();

        // Not authenticated -> block access
        if (userId == null || username == null)
        {
            vm.IsAuthenticated = false;
            vm.Message = "You are not logged in. Access to this protected endpoint is denied.";
            Response.StatusCode = 401; // real 401 for the demo
            return View(vm);
        }

        // Authenticated -> load and show the current user's data
        var user = _db.Users.FirstOrDefault(u => u.Id == userId.Value);
        if (user == null)
        {
            vm.IsAuthenticated = false;
            vm.Message = "Your session refers to a user that no longer exists.";
            Response.StatusCode = 401;
            return View(vm);
        }

        vm.IsAuthenticated = true;
        vm.CurrentUser = user;
        vm.Message = $"Authenticated request OK — session belongs to {user.Username}.";
        return View(vm);
    }

    // LIVE ATTACK DEMO: brute force. Because VulnerableLogin has NO lockout, NO rate limit,
    // and NO delay, an attacker can just loop a wordlist until a password matches.
    [HttpGet]
    public IActionResult BruteForce() => View(new BruteForceViewModel());

    [HttpPost]
    public IActionResult BruteForce(BruteForceViewModel vm)
    {
        vm.Attempted = true;
        vm.Log = new List<string>();

        // A tiny "leaked passwords" wordlist — the kind used in real credential attacks.
        var wordlist = new[]
        {
            "123456", "password", "letmein", "qwerty", "welcome",
            "password123", "bobpass", "admin123", "root", "monkey"
        };

        var user = _db.Users.FirstOrDefault(u => u.Username == vm.Username);

        // VULNERABLE: username enumeration — we can tell the account doesn't exist
        if (user == null)
        {
            vm.UserExists = false;
            vm.Message = $"Username '{vm.Username}' does not exist (enumeration leak — try alice, bob, or admin).";
            return View(vm);
        }

        foreach (var pw in wordlist)
        {
            vm.Attempts++;
            // VULNERABLE: no lockout, no throttle — every guess is allowed instantly
            bool match = user.PasswordPlain == pw; // plaintext compare
            vm.Log.Add($"Attempt {vm.Attempts,2}:  {vm.Username} / {pw,-12} -> {(match ? "✅ SUCCESS" : "❌ failed")}");
            if (match)
            {
                vm.Cracked = true;
                vm.FoundPassword = pw;
                break;
            }
        }

        vm.Message = vm.Cracked
            ? $"🔓 CRACKED in {vm.Attempts} attempts — nothing stopped the attack (no lockout, no rate limit)."
            : $"Not in this wordlist after {vm.Attempts} attempts — but note: the app never blocked us.";
        return View(vm);
    }

    // Clears the session so you can demo the "logged out -> 401" behaviour.
    [HttpGet]
    public IActionResult Logout()
    {
        HttpContext.Session.Clear();
        return RedirectToAction("Index");
    }
}
