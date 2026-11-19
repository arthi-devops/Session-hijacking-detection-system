Session Hijacking Detection and Prevention System

A Java-based cybersecurity application that detects and prevents suspicious session-token reuse using context-based risk analysis, session monitoring, honey tokens, and audit logging.

---

**Overview**

The Session Hijacking Detection and Prevention System is a cybersecurity application designed to identify suspicious attempts to reuse authenticated session identifiers.

Traditional authentication verifies a user during login, but a stolen session token may allow an attacker to impersonate an authenticated user. This project addresses that problem by continuously evaluating session requests using multiple security signals, including IP address changes, browser/device mismatches, geographical anomalies, invalid tokens, expired sessions, and honey-token usage.

The system combines a Java HTTP server, a risk evaluation engine, a browser-based interface, and a MySQL database to detect suspicious session activity and make risk-based access decisions.

---

**Features**

- **Secure User Authentication** – Validates login credentials using salted password hashes.
- **Session Token Management** – Generates and tracks authenticated session identifiers.
- **IP Address Monitoring** – Detects session requests originating from unexpected IP addresses.
- **Device & Browser Detection** – Identifies changes in browser or operating-system context.
- **Impossible Travel Detection** – Evaluates geographical distance and travel speed to identify suspicious location changes.
- **Honey Token Detection** – Uses decoy session tokens to identify unauthorized probing and token misuse.
- **Risk Scoring Engine** – Assigns risk scores based on detected security anomalies.
- **Risk-Based Access Control** – Allows, challenges, or denies requests based on risk levels.
- **Attacker Simulation** – Provides a controlled interface for testing session replay and suspicious requests.
- **Security Audit Logging** – Records login events, session activity, and security-related decisions.
- **MySQL Database Integration** – Stores users, sessions, honey tokens, audit records, and hijacking attempts.

---

**Detection Mechanisms**

The system evaluates multiple security signals to identify suspicious session activity.

| Detection Mechanism | Description |
|---|---|
| IP Mismatch | Detects session usage from a different IP address |
| Device Mismatch | Identifies changes in browser or User-Agent context |
| Impossible Travel | Detects geographically unrealistic travel within a short time |
| Invalid Token | Identifies unrecognized session identifiers |
| Expired / Revoked Session | Rejects inactive, expired, or revoked sessions |
| Honey Token Trigger | Detects the use of decoy session tokens |

**Risk Score & Access Decisions**

| Risk Score | Decision | Description |
|---|---|---|
| Below 40 | ALLOW | Request is accepted if no blocking condition applies |
| 40–69 | CHALLENGE | Additional verification is recommended |
| 70 and above | ACCESS_DENIED | High-risk request is denied |

Risk scores are based on configurable heuristic rules and are not statistical probabilities.

---

**System Architecture**

The system consists of the following major components:

- **User Portal** – Allows users to authenticate and access their session information.
- **Attacker Simulation Interface** – Simulates suspicious session-token submissions in a controlled environment.
- **Java HTTP Server** – Handles login requests, session creation, API requests, and coordination between components.
- **Risk Evaluation Engine** – Evaluates incoming session requests and calculates risk scores.
- **Session Management** – Tracks session tokens, user information, IP addresses, device context, timestamps, and expiry.
- **Honey Token Module** – Maintains decoy tokens and detects their usage.
- **Database Layer (JDBC)** – Connects the application to MySQL and manages persistent data.
- **Audit Logging Module** – Records security events and suspicious activities.

**Workflow**

1. The user enters login credentials.
2. The server validates the credentials against the database.
3. A session token is generated for a successful login.
4. Session metadata is recorded, and the session token is issued through an HttpOnly cookie.
5. Incoming session requests are evaluated against the stored context.
6. The Risk Engine checks for suspicious indicators.
7. A risk score and access decision are generated.
8. Security events and suspicious attempts are recorded in the database.

---

**Tech Stack**

| Technology | Purpose |
|---|---|
| Java | Backend logic, HTTP server, session management, and risk engine |
| HTML | Structure of the web interface |
| CSS | UI styling and responsive layout |
| JavaScript | Client-side interactions and API communication |
| MySQL | Persistent storage of security-related records |
| JDBC | Java–MySQL database connectivity |
| MySQL Connector/J | JDBC driver for MySQL |
| SHA-256 + Salt | Password hash verification in the prototype |
| Java HTTP Server API | HTTP server and API endpoint handling |

---

**Database Design**

The project uses the MySQL database:

`session_hijack_db`

The database contains five primary tables:

| Table | Purpose |
|---|---|
| `users` | Stores user accounts and authentication information |
| `sessions` | Stores session identifiers, metadata, activity, and expiry |
| `audit_log` | Maintains security event records |
| `honey_tokens` | Stores decoy tokens and trigger information |
| `hijack_attempts` | Records detected session hijacking attempts |

**Database Relationships**

- A user can have multiple sessions.
- A user can have multiple hijacking attempt records.
- A user can have multiple audit log entries.
- Sessions can be referenced in audit records and hijacking attempts.
- Honey tokens are maintained separately from legitimate sessions.

---

**Risk Analysis**

The Risk Engine evaluates session requests using weighted security checks.

| Security Check | Risk Contribution |
|---|---|
| IP / Token Replay Mismatch | 30 |
| Device Context Mismatch | 25 |
| Impossible Travel | 45 |
| Expired Session | 40 |
| Honey Token Trigger | 100 |

The system combines the triggered checks to calculate a risk score and determine the corresponding access decision.

**Impossible Travel Detection**

The system uses geographical coordinates and the Haversine formula to estimate the distance between two locations.

The estimated travel speed is calculated using:

\[
\text{Speed} = \frac{\text{Distance}}{\text{Elapsed Time}}
\]

If a session appears to travel an unrealistic distance within a short time, the request may be flagged as suspicious.

---

**Installation & Setup**

**Prerequisites**

Ensure that the following are installed:

- Java Development Kit (JDK)
- MySQL Server
- MySQL Connector/J
- Git

**1. Clone the Repository**

```bash
git clone https://github.com/USERNAME/REPOSITORY-NAME.git
```

Navigate to the project directory:

```bash
cd REPOSITORY-NAME
```

**2. Configure MySQL**

Start your MySQL server and create the database:

```sql
CREATE DATABASE session_hijack_db;
```

Import or execute the project's database schema to create the required tables.

**3. Configure Database Connection**

Configure the database connection using the project's `db.properties` file or supported environment variables.

Supported configuration variables include:

```env
DB_URL=jdbc:mysql://localhost:3306/session_hijack_db
DB_USER=your_mysql_username
DB_PASS=your_mysql_password
```

Alternatively, the application may use:

```env
DB_PASSWORD=your_mysql_password
DB_HOST=localhost
DB_NAME=session_hijack_db
```

Use your local MySQL credentials. Do not upload actual passwords or sensitive configuration files to GitHub.

**4. Configure MySQL Connector/J**

Ensure that the MySQL Connector/J JAR is available in the Java classpath before running the application.

---

**Running the Application**

After completing the database configuration:

1. Start the MySQL server.
2. Navigate to the project directory.
3. Ensure database credentials and JDBC configuration are correct.
4. Compile and run the Java application using the project's configured build/run method.
5. Wait for the server startup message in the terminal.
6. Open the user portal in your browser using the local URL displayed by the server.
7. Use the attacker simulation interface to perform controlled session-replay tests.

The application provides a user login interface and a separate attacker-simulation interface. Use the URLs printed by the application during startup.

The exact compilation and execution commands depend on the project's Java file structure and MySQL Connector/J configuration.

---

**Testing Scenarios**

The application can be tested using the following scenarios in a controlled local environment:

| Test Scenario | Expected Behaviour |
|---|---|
| Valid Login | Authenticates the user and creates a session |
| Invalid Login | Rejects credentials and records the event |
| Normal Session Usage | Evaluates the request under the original context |
| IP Mismatch | Detects a change in IP context |
| Device Mismatch | Identifies a browser/device-context change |
| Impossible Travel | Evaluates geographical distance and travel speed |
| Honey Token Usage | Detects the use of a decoy token |
| Invalid Token | Rejects an unrecognized session identifier |
| Expired / Revoked Session | Rejects an inactive or invalid session |
| Database Logging | Verifies security records in MySQL tables |

All attack simulations are intended for the project's controlled testing environment.

---

---

**Limitations**

- IP-based geolocation may be inaccurate due to VPNs, proxies, and mobile networks.
- User-Agent strings can be modified and are not reliable device identifiers.
- Rule-based risk scoring may produce false positives or false negatives.
- The project is an academic prototype and is not intended for production deployment.
- Active session storage is in-memory and may not support distributed deployments.
- The prototype uses SHA-256 with salt for password hashing; stronger password hashing algorithms are recommended for production systems.

---

**Future Enhancements**

- Implement stronger password hashing using Argon2id, bcrypt, or scrypt.
- Add multi-factor authentication and step-up verification.
- Implement token rotation and stronger session lifecycle controls.
- Add rate limiting and automated security alerts.
- Improve geolocation accuracy and confidence handling.
- Implement automated unit and integration testing.
- Add real-time monitoring dashboards and incident reports.
- Improve secure cookie configuration and HTTPS enforcement.
- Enhance scalability using a distributed session store.

---
