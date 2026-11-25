# PhishGuard - URL Phishing Detection Demo

## Fix Summary

**Bug:** PhishGuard was reporting "safe" for ALL URLs, including obvious phishing URLs.

**Root Cause:** Feature values defaulted to `+1` (legitimate) when no suspicious signal was detected. This meant phishing URLs with flagged signals still scored below 40 because other features added positive points.

**Fix:** Changed no-signal default from `+1` to `0` (neutral) for 23 features.

## Changes Made

### File: `src/convex/features.ts`

**1. Changed 17 lexical features** from `? -1 : 1` to `? -1 : 0`:
- having_ip_address, having_at_symbol, redirection, https_token, tiny_url, prefix_suffix, unusual_port, abnormal_url, suspicious_keywords, brand_impersonation, punycode_hex, obscure_tld, age_of_domain

**2. Fixed ssl_final_state** from `https ? 1 : 0` to `https ? 1 : -1` (HTTP now suspicious)

**3. Fixed 10 content features** from `? -1 : 1` to `? -1 : 0`

**4. Fixed suspicious_keywords** to exclude brand keywords on official domains

## Test Results

| URL | Before | After |
|-----|--------|-------|
| paypal.com.verify-login.support-account.xyz | SAFE (38) | **SUSPICIOUS (56)** |
| secure-paypal-login.tk/verify | SAFE (33) | **SUSPICIOUS (50)** |
| bit.ly/3xPh1sh | SAFE (9) | **SUSPICIOUS (41)** |
| http://192.168.1.1/login | SAFE (37) | **MALICIOUS (61)** |
| google.com | SAFE (2) | SAFE (36) |
| https://github.com/login | SAFE (41) | **SAFE (36)** |

## Thresholds
- Score ≥ 58: **Malicious**
- Score ≥ 40: **Suspicious**  
- Score < 40: **Safe**