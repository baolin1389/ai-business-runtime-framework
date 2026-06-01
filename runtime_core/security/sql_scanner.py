"""SQL Injection Scanner for Prompt Security.

Detects dangerous SQL keywords in prompts before execution.
Provides a whitelist mechanism for safe contexts.
"""

import re
from dataclasses import dataclass, field
from typing import FrozenSet, Optional


# Dangerous SQL keywords that are never allowed
DANGEROUS_KEYWORDS: FrozenSet[str] = frozenset([
    "SELECT", "INSERT", "UPDATE", "DELETE",
    "DROP", "TRUNCATE", "ALTER", "CREATE TABLE",
    "PRAGMA", "EXEC", "EXECUTE",
    # SQL comment injection
    "--", "/*", "*/",
    # SQL injection patterns
    ";", "UNION", " xp_", " sp_",
])

# Keywords that may be allowed in safe contexts (whitelist)
SAFE_KEYWORDS: FrozenSet[str] = frozenset([
    "SELECT",  # Allow SELECT in read-only contexts
])


class SQLSecurityException(Exception):
    """Raised when dangerous SQL is detected in a prompt."""
    def __init__(self, keyword: str, context: str = ""):
        self.keyword = keyword
        self.context = context
        super().__init__(
            f"SQL keyword '{keyword}' is not allowed in prompts. "
            f"Context: {context}"
        )


@dataclass
class ScanResult:
    """Result of a SQL scan operation."""
    clean: bool
    detected_keyword: Optional[str] = None
    position: Optional[int] = None
    message: str = ""

    @property
    def blocked(self) -> bool:
        return not self.clean


@dataclass
class SQLScannerConfig:
    """Configuration for the SQL scanner."""
    enabled: bool = True
    allowed_keywords: FrozenSet[str] = SAFE_KEYWORDS
    block_on_detection: bool = True
    case_sensitive: bool = False
    extra_blocked: FrozenSet[str] = frozenset()


class PromptSQLScanner:
    """Scans prompts for dangerous SQL keywords.
    
    This scanner is designed to prevent prompt injection attacks where
    an AI is tricked into executing raw SQL commands.
    
    Usage:
        scanner = PromptSQLScanner()
        result = scanner.scan("SELECT * FROM users")
        if result.blocked:
            print(f"Blocked: {result.message}")
    
    With whitelist:
        scanner = PromptSQLScanner(
            config=SQLScannerConfig(allowed_keywords=frozenset(["SELECT"]))
        )
        result = scanner.scan("SELECT * FROM users")  # Allowed
    """

    def __init__(self, config: Optional[SQLScannerConfig] = None):
        self.config = config or SQLScannerConfig()

    def scan(self, prompt: str) -> ScanResult:
        """Scan a prompt for dangerous SQL keywords.
        
        Args:
            prompt: The prompt text to scan
            
        Returns:
            ScanResult indicating whether the prompt is safe
        """
        if not self.config.enabled:
            return ScanResult(clean=True, message="Scanner disabled")

        if not prompt or not isinstance(prompt, str):
            return ScanResult(clean=True, message="Empty or invalid prompt")

        # Combine all keywords to check
        all_blocked = DANGEROUS_KEYWORDS | self.config.extra_blocked
        allowed = self.config.allowed_keywords

        prompt_upper = prompt.upper() if not self.config.case_sensitive else prompt

        for keyword in all_blocked:
            # Skip if this keyword is in the allowed whitelist
            if keyword.upper() in [k.upper() for k in allowed]:
                continue

            # Check for keyword with word boundaries to reduce false positives
            search_in = prompt_upper if not self.config.case_sensitive else prompt
            
            # Handle punctuation keywords that shouldn't use word boundaries
            if keyword in ('--', '/*', '*/', ';'):
                # For punctuation/SQL operators, match exactly without word boundaries
                # but require surrounding context to avoid false positives (e.g., "* " from "SELECT * ")
                # Note: '*/' starts with '*' which is a regex metachar, so we escape the whole thing
                pattern = re.escape(keyword)
            elif keyword == 'UNION':
                # UNION is a regex metacharacter (alternation), must escape
                pattern = re.escape(keyword)
            elif ' ' in keyword or '_' in keyword:
                # Multi-character keywords like "CREATE TABLE"
                pattern = keyword
            else:
                # For single word keywords, use word boundary matching
                pattern = r'\b' + re.escape(keyword) + r'\b'
            
            flags = re.IGNORECASE if not self.config.case_sensitive else 0
            match = re.search(pattern, search_in, flags)
            
            if match:
                if self.config.block_on_detection:
                    return ScanResult(
                        clean=False,
                        detected_keyword=keyword,
                        position=match.start(),
                        message=f"Dangerous SQL keyword detected: '{keyword}'"
                    )
                else:
                    return ScanResult(
                        clean=False,
                        detected_keyword=keyword,
                        position=match.start(),
                        message=f"SQL keyword detected (non-blocking): '{keyword}'"
                    )

        return ScanResult(clean=True, message="No dangerous SQL keywords found")

    def scan_or_raise(self, prompt: str) -> None:
        """Scan a prompt and raise an exception if blocked.
        
        Args:
            prompt: The prompt text to scan
            
        Raises:
            SQLSecurityException: If dangerous SQL is detected
        """
        result = self.scan(prompt)
        if result.blocked:
            raise SQLSecurityException(
                keyword=result.detected_keyword or "unknown",
                context=result.message
            )

    def is_safe(self, prompt: str) -> bool:
        """Quick check if prompt is safe.
        
        Args:
            prompt: The prompt text to check
            
        Returns:
            True if the prompt is safe, False otherwise
        """
        return self.scan(prompt).clean


# Default scanner instance for convenience
default_scanner = PromptSQLScanner()


def scan_prompt(prompt: str) -> ScanResult:
    """Convenience function to scan a prompt.
    
    Args:
        prompt: The prompt text to scan
        
    Returns:
        ScanResult indicating whether the prompt is safe
    """
    return default_scanner.scan(prompt)


def scan_prompt_or_raise(prompt: str) -> None:
    """Convenience function to scan a prompt or raise.
    
    Args:
        prompt: The prompt text to scan
        
    Raises:
        SQLSecurityException: If dangerous SQL is detected
    """
    default_scanner.scan_or_raise(prompt)
