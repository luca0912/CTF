# CTF Write-ups & Exploit Solutions

This repository collects my solutions, exploit scripts, and technical notes for various Capture The Flag (CTF) challenges, with a primary focus on **Binary Exploitation (Pwn)** and **Web Security**.

All scripts are developed for educational purposes and tested in controlled lab environments.

## Categories Covered

### Binary Exploitation (Pwn)
Challenges focused on memory corruption vulnerabilities, low-level debugging, and bypassing modern binary mitigations (using tools like `pwntools`, `GDB`, and `Ghidra`):
* **Stack-Based Exploitation:** Buffer Overflows, Shellcode Injection, and Stack Canary bypasses.
* **Code Reuse Attacks:** Return-Oriented Programming (ROP chains) and `ret2libc`.
* **Heap Exploitation:** Understanding allocator internals, Use-After-Free (UAF), and Double Free vulnerabilities.

### Web Security
Challenges covering common client-side and server-side web vulnerabilities (tested using `Burp Suite` and custom Python scripts):
* **Injection Flaws:** SQL Injection (SQLi) and OS Command Injection.
* **Authentication & Access Control:** Cookie/Session manipulation and Logic Bypasses.
* **Client-Side Attacks:** Cross-Site Scripting (XSS).

### Reverse Engineering & Symbolic Execution
A smaller collection of challenges focused on static/dynamic binary analysis and automated solving:
* **Reverse Engineering:** Analyzing compiled binaries, control flow, and validation logic.
* **Symbolic Execution:** Automating path exploration and constraint solving using **`angr`**.