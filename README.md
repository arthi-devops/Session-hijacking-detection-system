# SESSION HIJACKING DETECTION AND PREVENTION SYSTEM (JAVA + MYSQL)

A comprehensive, defense-in-depth academic cybersecurity platform that detects and mitigates HTTP session hijacking, impossible geographic travel velocity, token replay attacks, and token scraping using **Canary Honey Tokens**.

Built using **Java SE (Socket HTTP Server)** and backed by **MySQL 8.0/8.4/9.0 Server** via **MySQL Connector/J JDBC**.

---

## PROJECT OVERVIEW & ARCHITECTURE

The system implements a zero-trust session verification architecture:
1. **Cryptographically Secure Sessions**: Uses Java `SecureRandom` to issue 256-bit entropy hexadecimal session identifiers.
2. **Salted Credential Protection**: Passwords stored as salted SHA-256 hashes (`users` table).
3. **Multi-Signal Heuristic Risk Engine**: Evaluates incoming requests across 5 distinct risk heuristics:
   - **Canary Honey Token Traps** (Score: 100 &mdash; Immediate Access Denied)
   - **Impossible Geographic Travel Velocity** (Score: 45 &mdash; Haversine distance divided by elapsed time; triggers if speed > 900 km/h)
   - **IP Address Deviation** (Score: 30 &mdash; Client IP differs from authenticated session origin)
   - **Device & Fingerprint Mismatch** (Score: 25 &mdash; Browser/OS User-Agent mismatch)
   - **Session Expiration & Inactivity** (Score: 40 &mdash; Replay of timed-out or invalidated tokens)
4. **Autonomous Containment Policy**: If an active session is replayed from an anomalous location (e.g., Moscow simulation), access is denied, and the compromised victim session is immediately revoked and marked inactive in MySQL to protect the user.
5. **Canary Decoy Vault**: Exactly 30 unique honey tokens stored persistently in MySQL (`honey_tokens` table) that trigger alerts when probed.
6. **Centralized Immutable Audit Trail**: All authentication events, honey token hits, and replay attempts are recorded in MySQL `audit_log` and `hijack_attempts` tables.

---

## SYSTEM PREREQUISITES & SOFTWARE

To run this project on Windows, ensure the following are installed:
1. **Java Development Kit (JDK 17 or higher)** (Java 17, 21, or 25 recommended)
2. **MySQL Server 8.0, 8.4, or 9.0** (Community Edition)
3. **MySQL Workbench** (optional, recommended for visual table inspection) or MySQL Command Line Client
4. **Web Browser** (Google Chrome, Mozilla Firefox, Microsoft Edge, or Brave)

---

## STEP-BY-STEP WINDOWS SETUP GUIDE

### Step 1: Verify Java and MySQL Installations

Open Windows PowerShell and check tool versions:

```powershell
# Check Java Compiler and Runtime
java -version
javac -version

# Check MySQL Command Line Client
mysql --version
```

If `mysql` is not in your system PATH, you can use the direct path to the MySQL binary:
```powershell
& "C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe" --version
```

---

### Step 2: Ensure MySQL Server is Running

Check the status of your MySQL Windows service:

```powershell
Get-Service *mysql*
```

If the service status is `Stopped`, start it in an elevated PowerShell:
```powershell
Start-Service MySQL84    # Or Start-Service MySQL / MySQL80 depending on your service name
```

---

### Step 3: Create the Database & Tables

Execute the provided database initialization script `database/schema.sql`.

#### Option A: Using MySQL Command Line Client
```powershell
# Run the schema script (enter your MySQL root password when prompted)
mysql -u root -p < database\schema.sql
```
*(If `mysql` is not in PATH, use:)*
```powershell
& "C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe" -u root -p < database\schema.sql
```

#### Option B: Using MySQL Workbench
1. Open **MySQL Workbench** and connect to your local instance.
2. Click **File &rarr; Open SQL Script...** and select `database\schema.sql`.
3. Click the **Execute (Lightning icon)** button to create the database and tables.

---

### Step 4: Configure Database Credentials

The application reads database connection settings from `db.properties` in the project root:

```properties
# db.properties
db.host=localhost
db.port=3306
db.name=session_hijack_db
db.user=root
db.password=YOUR_MYSQL_PASSWORD_HERE
db.url=jdbc:mysql://localhost:3306/session_hijack_db?serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false
```

> **Note:** Alternatively, you can set environment variables in PowerShell:
> ```powershell
> $env:DB_USER = "root"
> $env:DB_PASS = "your_password"
> ```

---

### Step 5: Verify the MySQL JDBC Driver

The required **MySQL Connector/J JDBC Driver** is pre-packaged in the project under:
```
lib/mysql-connector-j-26.7.0.jar
```
No manual downloading or installation is required.

---

### Step 6: Compile the Java Source Files

Run the compilation script or use PowerShell directly:

#### Using Batch Script:
```cmd
build.bat
```

#### Using PowerShell:
```powershell
.\build.ps1
```

*(Or manual command):*
```powershell
if (-not (Test-Path "out")) { New-Item -ItemType Directory -Path "out" | Out-Null }
javac -cp "lib/mysql-connector-j-26.7.0.jar;." -d out (Get-ChildItem -Path app, db, engine, exceptions, logging, model, test, util, web -Filter *.java).FullName
```

---

### Step 7: Run the Verification Tests

Before starting the server, run the automated test suite to verify all cryptographic algorithms, OOP models, and detection rules:

```powershell
.\run-tests.bat
```
*(Or manual command):*
```powershell
java -cp "out;lib/mysql-connector-j-26.7.0.jar" test.SystemVerificationTest
```
You will see `47 PASSED, 0 FAILED`.

---

### Step 8: Start the Web Server

Launch the web application:

#### Using Batch Script:
```cmd
run.bat
```

#### Using PowerShell:
```powershell
.\run.ps1
```
*(Or manual command):*
```powershell
java -cp "out;lib/mysql-connector-j-26.7.0.jar" web.InstaServer 8080
```

When started, you will see:
```
================================================================================
  CYBERGUARD: SESSION HIJACKING DETECTION & PREVENTION SYSTEM (JAVA + MYSQL)
================================================================================
[+] MySQL initialized successfully.
[+] Tables verified: users, sessions, audit_log, honey_tokens, hijack_attempts.
[+] Honey tokens loaded into active vault: 30 decoy traps.
[+] HTTP Web Server running at:
    -> User Portal:        http://localhost:8080/
    -> Attacker Simulator: http://localhost:8080/attacker
================================================================================
```

---

## DEMONSTRATION WORKFLOW FOR EVALUATOR

### Demo Accounts Seeded in MySQL
| Username | Password | Role | Password Storage |
| :--- | :--- | :--- | :--- |
| `priya` | `CyberGuard#2026` | Standard User | Salted SHA-256 Hash |
| `admin` | `AdminPass#2026` | Administrator | Salted SHA-256 Hash |
| `analyst` | `Security@2026` | Security Analyst | Salted SHA-256 Hash |

---

### Demonstration 1: Legitimate User Login & Active Session Tracking

1. Open your browser and navigate to:
   ```
   http://localhost:8080/
   ```
2. Click the quick-fill pill button **`priya : CyberGuard#2026`** (or enter the credentials manually).
3. Click **Authenticate & Initialize Session**.
4. The page will transition to the **Client Security Dashboard**:
   - Displays your **Active Session ID** (generated via `SecureRandom`).
   - Displays client baseline telemetry: **IP Address**, **Estimated Origin**, **Detected Browser**, and **Operating System**.
   - Displays the **Honey Token Vault** showing the 30 active decoy traps from MySQL.
   - Displays the **Live Database Audit Trail** (syncing every 3 seconds from `audit_log`).
5. Click the **Copy ID** button to copy your active session ID to the clipboard.

---

### Demonstration 2: Attack Simulation 1 &mdash; Moscow Session Replay

1. Open the Attacker Console in a new tab:
   ```
   http://localhost:8080/attacker
   ```
2. Click the scenario card: **Simulation 1: Moscow Replay**.
   - This automatically configures:
     - **Attacker Alias**: `Ivan (Moscow Adversary)`
     - **Origin Location**: `Moscow, Russia`
     - **Attacker IP**: `95.24.88.3`
     - **User-Agent**: `Firefox 131 on Linux`
3. Paste the legitimate session ID you copied from Demonstration 1 into the **Target Session ID** box.
4. Click **Attempt Access**.
5. **Immediate Detection Result**:
   - **Access Decision**: **`ACCESS DENIED`** (Highlighted in glowing red).
   - **Risk Score**: **`100 / 100`** (Critical Risk).
   - **Detection Reason**: Impossible travel velocity (> 5,985 km traversed in seconds, exceeding the 900 km/h commercial flight threshold), IP address deviation, and device fingerprint mismatch.
   - **Policy Action**: Target victim session **immediately revoked and neutralized in MySQL** to protect the legitimate user.
6. Verify in the User tab (`http://localhost:8080/`): The session is now revoked, and the event appears in the live audit log.

---

### Demonstration 3: Attack Simulation 2 &mdash; Honey Token Decoy Traps

1. On the Attacker Console (`http://localhost:8080/attacker`), click **Simulation 2: Honey Token Decoy**.
   - This selects a decoy token from the 30 canary honey tokens (e.g. `HT-db97acd81fbf0dfd1054a6840d56e140`).
2. Click **Attempt Access**.
3. **Immediate Detection Result**:
   - **Access Decision**: **`ACCESS DENIED`**.
   - **Risk Score**: **`100 / 100`**.
   - **Detection Reason**: *Honey token decoy trap triggered! Unallocated canary token submitted by attacker.*
4. The honey token is marked as `TRIGGERED` in MySQL, incrementing its `attempt_count` and recording the event in `audit_log` and `hijack_attempts`.

---

### Demonstration 4: Unknown / Random Invalid Token Rejection

1. On the Attacker Console, click **Simulation 3: Random Invalid Token** (or type any random string like `fake_token_xyz`).
2. Click **Attempt Access**.
3. The system evaluates the token, recognizes it was never issued, rejects access with **`ACCESS DENIED`** (Risk score 95), and logs the event.

---

## DATABASE VERIFICATION IN MYSQL WORKBENCH / CLI

To show your evaluator the actual tables, run the verification queries in `database/demo_queries.sql`:

```powershell
mysql -u root -p session_hijack_db < database\demo_queries.sql
```

Or open `database/demo_queries.sql` in MySQL Workbench and execute the queries individually:

### Key Evaluation Queries:

1. **Confirm all 5 required tables exist**:
   ```sql
   SHOW TABLES;
   ```

2. **Confirm exactly 30 honey tokens are configured**:
   ```sql
   SELECT COUNT(*) AS total_honey_tokens FROM honey_tokens;
   ```

3. **Show all 30 honey tokens and trigger status**:
   ```sql
   SELECT honey_token_id, token_hash, is_triggered, triggered_at, attempt_count FROM honey_tokens;
   ```

4. **Show registered users with salted password hashes**:
   ```sql
   SELECT user_id, username, password_hash, password_salt, is_active FROM users;
   ```

5. **Show active and revoked sessions**:
   ```sql
   SELECT session_id, user_id, ip_address, location, browser, operating_system, is_active, revoked_at FROM sessions ORDER BY created_at DESC;
   ```

6. **Show latest security audit logs**:
   ```sql
   SELECT audit_id, event_timestamp, event_type, username, source_ip, source_location, risk_score, decision, reason FROM audit_log ORDER BY audit_id DESC LIMIT 15;
   ```

7. **Show Moscow replay attack interceptions**:
   ```sql
   SELECT * FROM hijack_attempts WHERE attacker_location LIKE '%Moscow%' ORDER BY attempt_id DESC;
   ```

8. **Show overall metrics summary**:
   ```sql
   SELECT 
       (SELECT COUNT(*) FROM users) AS total_users,
       (SELECT COUNT(*) FROM sessions) AS total_sessions,
       (SELECT COUNT(*) FROM audit_log WHERE decision = 'ACCESS_DENIED') AS denied_attacks,
       (SELECT COUNT(*) FROM honey_tokens WHERE is_triggered = TRUE) AS triggered_traps;
   ```

---

## STANDALONE TERMINAL CLI DEMO

If you want to demonstrate the core OOP concepts directly in PowerShell without a browser:

```powershell
.\run-cli.bat
```
*(Or `java -cp "out;lib/mysql-connector-j-26.7.0.jar" app.Main`)*

This provides an interactive terminal menu:
- `1` &rarr; Legitimate owner action (touch & rotate token)
- `2` &rarr; Simulation 1: Replay from Moscow
- `3` &rarr; Simulation 2: Trigger honey token trap
- `4` &rarr; Display active session & vault status
- `0` &rarr; Exit

---

## TROUBLESHOOTING GUIDE

| Issue | Cause | Solution |
| :--- | :--- | :--- |
| `Access denied for user 'root'@'localhost'` | Incorrect MySQL password | Open `db.properties` and update `db.password` with your actual MySQL root password. |
| `Communications link failure` | MySQL Server service stopped | Run `Start-Service MySQL84` (or `net start MySQL84`) in PowerShell as Administrator. |
| `Unknown database 'session_hijack_db'` | Schema script not executed | Run `mysql -u root -p < database\schema.sql` to initialize the database and tables. |
| `Address already in use: bind` | Port 8080 occupied | Run on an alternate port: `java -cp "out;lib/mysql-connector-j-26.7.0.jar" web.InstaServer 8081` |
| `ClassNotFoundException: com.mysql.cj.jdbc.Driver` | Missing classpath entry | Ensure `-cp "out;lib/mysql-connector-j-26.7.0.jar"` is included in the java command. |

---

## PROJECT STRUCTURE

```
proj/
├── app/
│   └── Main.java                       # Standalone interactive CLI demonstration
├── database/
│   ├── schema.sql                      # Complete 5-table MySQL schema with seed data
│   └── demo_queries.sql                # Evaluation queries for MySQL Workbench / CLI
├── db/
│   ├── Db.java                         # Centralized MySQL JDBC connection and DAO manager
│   └── schema.sql                      # Schema mirror
├── engine/
│   ├── RiskCheck.java                  # Functional interface for polymorphic risk heuristics
│   └── RiskEngine.java                 # Heuristic evaluation engine with scoring rules
├── exceptions/
│   └── HijackException.java            # Domain checked exception for session anomalies
├── lib/
│   └── mysql-connector-j-26.7.0.jar    # Official MySQL Connector/J JDBC Driver
├── logging/
│   ├── AuditLogger.java                # Base abstract audit logger
│   ├── Db.java                         # MySQL gateway (replaces legacy SQLite)
│   ├── DbAuditLogger.java              # Dual-logging to MySQL audit_log and text file
│   └── SessionLogger.java              # File-based text audit logger (audit.log)
├── model/
│   ├── AttackType.java                 # Enum representing attack classifications and weights
│   ├── Detectable.java                 # Interface defining polymorphic risk() method
│   ├── Entity.java                     # Base abstract entity (id, equality, ordering)
│   ├── HijackAttempt.java              # Intercepted attack model with speed/distance math
│   ├── HoneyToken.java                 # Canary trap entity managing 30 decoy IDs
│   ├── Session.java                    # Session entity with Builder, Snapshot, chaining
│   └── User.java                       # User entity with salted SHA-256 verification
├── test/
│   └── SystemVerificationTest.java     # Automated test suite (47 verification checks)
├── util/
│   ├── BrowserDetector.java            # User-Agent parser for browser and OS extraction
│   ├── CountryDb.java                  # Pre-configured geographic simulation origins
│   ├── GeoLocator.java                 # Geolocation resolver and Haversine distance calculator
│   └── TokenUtil.java                  # SecureRandom tokens and salted SHA-256 password hashes
├── web/
│   ├── index.html                      # Page A: User Login & Security Console
│   ├── attacker.html                   # Page B: Attacker Simulation Console
│   └── InstaServer.java                # Built-in HTTP server and REST endpoints
├── build.bat / build.ps1               # 1-Click Windows build scripts
├── run.bat / run.ps1                   # 1-Click Windows server startup scripts
├── run-cli.bat                         # 1-Click Windows CLI demonstration script
├── run-tests.bat                       # 1-Click Windows test suite runner
├── db.properties                       # Local database connection credentials
├── db.properties.example               # Safe configuration template with placeholders
├── .gitignore                          # Standard gitignore for secrets and binaries
└── README.md                           # Comprehensive documentation
```
