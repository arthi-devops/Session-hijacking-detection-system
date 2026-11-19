-- ========================================================
-- SESSION HIJACKING DETECTION AND PREVENTION SYSTEM
-- Final Academic Project - Database Schema for MySQL 8.0+
-- Database: session_hijack_db
-- ========================================================

CREATE DATABASE IF NOT EXISTS session_hijack_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE session_hijack_db;

-- --------------------------------------------------------
-- Table 1: users
-- Stores authenticated application users with salted hashes
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL,
    password_salt VARCHAR(64) NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    INDEX idx_user_username (username)
) ENGINE=InnoDB;

-- --------------------------------------------------------
-- Table 2: sessions
-- Tracks legitimate and invalidated active session records
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    session_id VARCHAR(128) PRIMARY KEY,
    user_id INT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    location VARCHAR(128) DEFAULT 'Unknown',
    browser VARCHAR(64) DEFAULT 'Unknown',
    operating_system VARCHAR(32) DEFAULT 'Unknown',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    revoked_at DATETIME NULL,
    INDEX idx_sessions_user (user_id),
    INDEX idx_sessions_status (is_active),
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- --------------------------------------------------------
-- Table 3: audit_log
-- Centralized immutable audit trail for security events
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_timestamp DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
    event_type VARCHAR(64) NOT NULL,
    username VARCHAR(64) NULL,
    user_id INT NULL,
    session_reference VARCHAR(128) NULL,
    source_ip VARCHAR(45) NULL,
    source_location VARCHAR(128) NULL,
    browser VARCHAR(64) NULL,
    operating_system VARCHAR(32) NULL,
    risk_score INT NULL,
    decision VARCHAR(32) NULL,
    reason VARCHAR(255) NULL,
    details TEXT NULL,
    INDEX idx_audit_event (event_type),
    INDEX idx_audit_timestamp (event_timestamp),
    INDEX idx_audit_session (session_reference)
) ENGINE=InnoDB;

-- --------------------------------------------------------
-- Table 4: honey_tokens
-- Exactly 30 decoy session IDs to detect unauthorized token use
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS honey_tokens (
    honey_token_id INT AUTO_INCREMENT PRIMARY KEY,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    triggered_at DATETIME NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    INDEX idx_honey_token (token_hash)
) ENGINE=InnoDB;

-- --------------------------------------------------------
-- Table 5: hijack_attempts
-- Logs specific details of replay & hijacking detections
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS hijack_attempts (
    attempt_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_timestamp DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
    target_session_reference VARCHAR(128) NULL,
    submitted_token_hash VARCHAR(128) NOT NULL,
    attacker_ip VARCHAR(45) NOT NULL,
    attacker_location VARCHAR(128) NOT NULL,
    attacker_browser VARCHAR(64) NOT NULL,
    risk_score INT NOT NULL,
    attack_type VARCHAR(64) NOT NULL,
    detection_reason VARCHAR(255) NOT NULL,
    decision VARCHAR(32) NOT NULL,
    INDEX idx_hijack_token (submitted_token_hash),
    INDEX idx_hijack_time (event_timestamp)
) ENGINE=InnoDB;

-- ========================================================
-- SEED DATA: DEMO USERS
-- Passwords stored strictly as salted SHA-256 hashes
-- 1. Username: priya   | Password: CyberGuard#2026
-- 2. Username: admin   | Password: AdminPass#2026
-- 3. Username: analyst | Password: Security@2026
-- ========================================================
INSERT IGNORE INTO users (username, password_hash, password_salt, is_active) VALUES
('priya',   '08d14b83d492385617bbf3e7c54e9829bdc64889557b70530e021abc144249c7', 'a1b2c3d4e5f60718293a4b5c6d7e8f90', TRUE),
('admin',   'bafabc30b58ef34016e273bbddb0686cfebaafc11cfab4064df47b33a2629185', 'f0e1d2c3b4a5968778695a4b3c2d1e0f', TRUE),
('analyst', '23d58e1c899473b25e8eed7201bab7bcf26103c574ca9e7774900a757149ef5a', '11223344556677889900aabbccddeeff', TRUE);

-- ========================================================
-- SEED DATA: EXACTLY 30 HONEY TOKENS (DECOY CANARY TOKENS)
-- Generated using cryptographically secure random values
-- ========================================================
INSERT IGNORE INTO honey_tokens (token_hash, is_triggered, attempt_count) VALUES
('HT-db97acd81fbf0dfd1054a6840d56e140', FALSE, 0),
('HT-c9eea8d65bb405c3c8abb9dcd763894e', FALSE, 0),
('HT-d765f048666c24db8923c3721b954a8b', FALSE, 0),
('HT-5b4ae662dce8c02e0e25d084141846c9', FALSE, 0),
('HT-509622158d2a1a76398504e9a42979fc', FALSE, 0),
('HT-29ce78604cdeb5be78efd3a584148e19', FALSE, 0),
('HT-017636b3ac7b903cd4241e1ae4d0f753', FALSE, 0),
('HT-6ebdf890f986883f0cdabd59ad24ba22', FALSE, 0),
('HT-02a160d45412c12e7be346bff747e1a0', FALSE, 0),
('HT-33a281e7b55714d11436ee84f9b88f6b', FALSE, 0),
('HT-59a3b4d182ae77ed7307755053be92d6', FALSE, 0),
('HT-1d77a757a9428273d59f91b575a5b28e', FALSE, 0),
('HT-ddd37d4123c5e1005838f9107da4a6da', FALSE, 0),
('HT-7874fdf7b06a4f1202f330e31d09a85d', FALSE, 0),
('HT-27355a126f3be8d716a0f2a23105c74f', FALSE, 0),
('HT-adf0ad77b1599ab4accab556f52b7af4', FALSE, 0),
('HT-3389a9e0381643cc96763d7e92000ab2', FALSE, 0),
('HT-6727fe1af79552f290f033a9a62cc75c', FALSE, 0),
('HT-abf4011982f7793f8150957288d565e7', FALSE, 0),
('HT-a74ed764aa1655934db38d13a3ebfee3', FALSE, 0),
('HT-e0aa2e78c0cc9ebb46fa516a3dd19824', FALSE, 0),
('HT-c4cec354ac913f6af9d44cc41714e834', FALSE, 0),
('HT-e869d4c71a95426bd605db01293b577f', FALSE, 0),
('HT-1bebc63b6102e0c01c8349084e72070a', FALSE, 0),
('HT-3f41213cde83ec36e6289a139c349940', FALSE, 0),
('HT-d8b6951850a6d672d8a569d684216ca2', FALSE, 0),
('HT-3b858093f917acd11348fd5a8093cdb9', FALSE, 0),
('HT-1846bc38e807a165bfd09f50226068d5', FALSE, 0),
('HT-77ed1b6cc9b533f9d1f9c6e46ba37f3f', FALSE, 0),
('HT-e533c796db202a9fe404ce9df7ac171d', FALSE, 0);
