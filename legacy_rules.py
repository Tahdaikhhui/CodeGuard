"""Original CodeGuard rule catalog, retained from the previous release."""
def legacy_patterns():
    """Initialize comprehensive vulnerability patterns with enterprise-grade detection"""
    return {
        'python': [
            # Code Injection Patterns
            {
                'pattern': r'\beval\s*\([^)]*[a-zA-Z_$][a-zA-Z0-9_$]*',
                'issue': 'Code Injection via eval()',
                'severity': 'Critical',
                'description': 'Dynamic code execution using eval() with user input',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-95',
                'recommendation': 'Replace eval() with safe alternatives like ast.literal_eval() for data parsing',
                'category': 'code_injection'
            },
            {
                'pattern': r'\bexec\s*\([^)]*[a-zA-Z_$][a-zA-Z0-9_$]*',
                'issue': 'Code Execution via exec()',
                'severity': 'Critical',
                'description': 'Direct code execution with user input detected',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-95',
                'recommendation': 'Avoid exec() entirely. Use specific APIs for required functionality',
                'category': 'code_injection'
            },
            
            # SQL Injection Patterns
            {
                'pattern': r'(cursor|connection)\.execute\s*\([^)]*[\'\"]\s*SELECT.*[\'\"]\s*%',
                'issue': 'SQL Injection Vulnerability',
                'severity': 'Critical',
                'description': 'SQL query with string formatting vulnerability',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-89',
                'recommendation': 'Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                'category': 'sql_injection'
            },
            {
                'pattern': r'f[\'\"]\s*SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\{[^}]*\}',
                'issue': 'SQL Injection via F-string',
                'severity': 'Critical',
                'description': 'SQL injection via f-string formatting',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-89',
                'recommendation': 'Use parameterized queries instead of f-string formatting',
                'category': 'sql_injection'
            },
            
            # Command Injection Patterns
            {
                'pattern': r'\bos\.system\s*\([^)]*[a-zA-Z_$][a-zA-Z0-9_$]*',
                'issue': 'Command Injection Vulnerability',
                'severity': 'Critical',
                'description': 'OS command execution with user input',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-78',
                'recommendation': 'Use subprocess with shell=False and validate inputs: subprocess.run(["ls", user_path], shell=False)',
                'category': 'command_injection'
            },
            {
                'pattern': r'\bsubprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True',
                'issue': 'Shell Injection Risk',
                'severity': 'High',
                'description': 'Subprocess with shell=True can lead to command injection',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-78',
                'recommendation': 'Set shell=False and pass command as list: subprocess.run(["command", "arg"], shell=False)',
                'category': 'command_injection'
            },
            
            # Credential Exposure
            {
                'pattern': r'\b(password|pwd|secret|key|token|api_key|auth)\s*=\s*[\'"][^\'"]{8,}[\'"]',
                'issue': 'Hardcoded Credentials',
                'severity': 'High',
                'description': 'Sensitive credentials found in source code',
                'confidence': 0.8,
                'owasp_category': 'A07:2021-Identification and Authentication Failures',
                'cwe_id': 'CWE-798',
                'recommendation': 'Store credentials in environment variables: password = os.getenv("DB_PASSWORD")',
                'category': 'credentials'
            },
            {
                'pattern': r'-----BEGIN\s+(RSA\s+|DSA\s+|EC\s+)?PRIVATE\s+KEY-----',
                'issue': 'Private Key Exposure',
                'severity': 'Critical',
                'description': 'Private key embedded in source code',
                'confidence': 1.0,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-798',
                'recommendation': 'Store private keys in secure key management systems or encrypted files',
                'category': 'credentials'
            },
            
            # Deserialization Issues
            {
                'pattern': r'\bpickle\.loads?\s*\([^)]*[a-zA-Z_$]',
                'issue': 'Insecure Deserialization',
                'severity': 'Critical',
                'description': 'Pickle deserialization can execute arbitrary code',
                'confidence': 0.9,
                'owasp_category': 'A08:2021-Software and Data Integrity Failures',
                'cwe_id': 'CWE-502',
                'recommendation': 'Use JSON for data serialization or verify pickle data with HMAC signatures',
                'category': 'deserialization'
            },
            {
                'pattern': r'\byaml\.load\s*\([^)]*Loader\s*=\s*yaml\.Loader',
                'issue': 'Unsafe YAML Deserialization',
                'severity': 'High',
                'description': 'YAML loading with unsafe Loader can execute arbitrary code',
                'confidence': 0.9,
                'owasp_category': 'A08:2021-Software and Data Integrity Failures',
                'cwe_id': 'CWE-502',
                'recommendation': 'Use yaml.safe_load() instead of yaml.load() with unsafe loaders',
                'category': 'deserialization'
            },
            
            # Cryptographic Issues
            {
                'pattern': r'\b(md5|MD5)\s*\(',
                'issue': 'Weak Cryptographic Hash (MD5)',
                'severity': 'Medium',
                'description': 'MD5 is cryptographically broken and should not be used',
                'confidence': 0.9,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-327',
                'recommendation': 'Use SHA-256 or bcrypt for password hashing: hashlib.sha256() or bcrypt.hashpw()',
                'category': 'crypto'
            },
            {
                'pattern': r'\brandom\.random\(\)',
                'issue': 'Weak Random Number Generation',
                'severity': 'Medium',
                'description': 'random.random() is not cryptographically secure',
                'confidence': 0.7,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-338',
                'recommendation': 'Use secrets module for cryptographic operations: secrets.randbelow()',
                'category': 'crypto'
            },
            
            # Path Traversal
            {
                'pattern': r'\bopen\s*\([^)]*\.\.\/',
                'issue': 'Path Traversal Vulnerability',
                'severity': 'High',
                'description': 'File access with path traversal patterns',
                'confidence': 0.8,
                'owasp_category': 'A01:2021-Broken Access Control',
                'cwe_id': 'CWE-22',
                'recommendation': 'Validate file paths: os.path.abspath(os.path.join(safe_dir, filename))',
                'category': 'path_traversal'
            },
            
            # Configuration Issues
            {
                'pattern': r'debug\s*=\s*True',
                'issue': 'Debug Mode Enabled',
                'severity': 'Medium',
                'description': 'Debug mode should be disabled in production',
                'confidence': 0.8,
                'owasp_category': 'A05:2021-Security Misconfiguration',
                'cwe_id': 'CWE-489',
                'recommendation': 'Set debug=False in production and use environment variables for configuration',
                'category': 'configuration'
            },
            {
                'pattern': r'ssl_verify\s*=\s*False',
                'issue': 'SSL Verification Disabled',
                'severity': 'High',
                'description': 'SSL certificate verification is disabled',
                'confidence': 0.9,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-295',
                'recommendation': 'Always verify SSL certificates or use custom CA bundle if needed',
                'category': 'crypto'
            }
        ],
        
        'javascript': [
            # Code Injection
            {
                'pattern': r'\beval\s*\([^)]*[a-zA-Z_$]',
                'issue': 'Code Injection via eval()',
                'severity': 'Critical',
                'description': 'eval() can execute arbitrary JavaScript code',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-95',
                'recommendation': 'Use JSON.parse() for JSON data or implement proper input validation',
                'category': 'code_injection'
            },
            {
                'pattern': r'Function\s*\([^)]*[a-zA-Z_$]',
                'issue': 'Dynamic Function Creation',
                'severity': 'High',
                'description': 'Dynamic function creation with user input',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-95',
                'recommendation': 'Avoid dynamic function creation with user input',
                'category': 'code_injection'
            },
            
            # XSS Vulnerabilities
            {
                'pattern': r'\.innerHTML\s*=\s*[a-zA-Z_$]',
                'issue': 'Cross-Site Scripting (XSS)',
                'severity': 'High',
                'description': 'innerHTML assignment with user data can lead to XSS',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-79',
                'recommendation': 'Use textContent for safe text insertion or sanitize HTML with DOMPurify',
                'category': 'xss'
            },
            {
                'pattern': r'document\.write\s*\([^)]*[a-zA-Z_$]',
                'issue': 'XSS via document.write',
                'severity': 'High',
                'description': 'document.write with user input can lead to XSS',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-79',
                'recommendation': 'Use modern DOM methods like createElement() and textContent',
                'category': 'xss'
            },
            {
                'pattern': r'dangerouslySetInnerHTML\s*:\s*\{\s*__html\s*:\s*[a-zA-Z_$]',
                'issue': 'React XSS Vulnerability',
                'severity': 'High',
                'description': 'dangerouslySetInnerHTML with user data',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-79',
                'recommendation': 'Sanitize HTML content with DOMPurify before using dangerouslySetInnerHTML',
                'category': 'xss'
            },
            
            # Client-side Security
            {
                'pattern': r'localStorage\.setItem.*?[a-zA-Z_$].*?(password|token|key)',
                'issue': 'Sensitive Data in Local Storage',
                'severity': 'Medium',
                'description': 'Sensitive data stored in localStorage',
                'confidence': 0.8,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-922',
                'recommendation': 'Use secure HTTP-only cookies or sessionStorage with encryption',
                'category': 'data_exposure'
            },
            {
                'pattern': r'Math\.random\(\)',
                'issue': 'Weak Random Number Generation',
                'severity': 'Low',
                'description': 'Math.random() is not cryptographically secure',
                'confidence': 0.6,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-338',
                'recommendation': 'Use crypto.getRandomValues() for cryptographic random numbers',
                'category': 'crypto'
            },
            
            # URL Manipulation
            {
                'pattern': r'window\.location\s*=\s*[a-zA-Z_$]',
                'issue': 'Open Redirect Vulnerability',
                'severity': 'Medium',
                'description': 'URL redirection with user input',
                'confidence': 0.7,
                'owasp_category': 'A01:2021-Broken Access Control',
                'cwe_id': 'CWE-601',
                'recommendation': 'Validate redirect URLs against whitelist of allowed domains',
                'category': 'redirect'
            }
        ],
        
        'typescript': [
            # Inherit JavaScript patterns plus TypeScript-specific
            {
                'pattern': r'\beval\s*\(',
                'issue': 'Code Injection via eval()',
                'severity': 'Critical',
                'description': 'eval() can execute arbitrary code',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-95',
                'recommendation': 'Use JSON.parse() for JSON data or proper input validation',
                'category': 'code_injection'
            },
            {
                'pattern': r'any\s+\w+.*?=.*?(req\.|request\.|user)',
                'issue': 'Type Safety Bypass',
                'severity': 'Medium',
                'description': 'Using any type with user input bypasses type safety',
                'confidence': 0.7,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-20',
                'recommendation': 'Use proper TypeScript types and input validation instead of any',
                'category': 'type_safety'
            }
        ],
        
        'c': [
            # Buffer Overflow Patterns
            {
                'pattern': r'\bgets\s*\(',
                'issue': 'Buffer Overflow (gets)',
                'severity': 'Critical',
                'description': 'gets() is unsafe and can cause buffer overflow',
                'confidence': 1.0,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-120',
                'recommendation': 'Use fgets() with buffer size limit: fgets(buffer, sizeof(buffer), stdin)',
                'category': 'buffer_overflow'
            },
            {
                'pattern': r'\bstrcpy\s*\(',
                'issue': 'Buffer Overflow (strcpy)',
                'severity': 'High',
                'description': 'strcpy() does not check buffer boundaries',
                'confidence': 0.9,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-120',
                'recommendation': 'Use strncpy() or snprintf(): strncpy(dest, src, sizeof(dest)-1)',
                'category': 'buffer_overflow'
            },
            {
                'pattern': r'\bsprintf\s*\(',
                'issue': 'Buffer Overflow (sprintf)',
                'severity': 'High',
                'description': 'sprintf() does not check buffer size',
                'confidence': 0.9,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-120',
                'recommendation': 'Use snprintf(): snprintf(buffer, sizeof(buffer), format, args)',
                'category': 'buffer_overflow'
            },
            
            # Memory Management
            {
                'pattern': r'\bmalloc\s*\([^)]*\)\s*;(?!\s*if)',
                'issue': 'Unchecked malloc()',
                'severity': 'Medium',
                'description': 'malloc() return value not checked for NULL',
                'confidence': 0.7,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-252',
                'recommendation': 'Always check malloc() return value: if (!ptr) { handle_error(); }',
                'category': 'memory_management'
            },
            
            # Command Injection
            {
                'pattern': r'\bsystem\s*\([^)]*[a-zA-Z_$]',
                'issue': 'Command Injection',
                'severity': 'Critical',
                'description': 'system() can execute arbitrary commands',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-78',
                'recommendation': 'Use execv() family functions with validated arguments',
                'category': 'command_injection'
            }
        ],
        
        'cpp': [
            # All C patterns plus C++ specific
            {
                'pattern': r'\bstd::system\s*\(',
                'issue': 'Command Injection (C++)',
                'severity': 'Critical',
                'description': 'std::system() can execute arbitrary shell commands',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-78',
                'recommendation': 'Use safer alternatives or validate input thoroughly',
                'category': 'command_injection'
            },
            {
                'pattern': r'\bdelete\s+\w+;.*?\1',
                'issue': 'Double Delete',
                'severity': 'High',
                'description': 'Potential double delete detected',
                'confidence': 0.6,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-415',
                'recommendation': 'Set pointer to nullptr after delete and use smart pointers',
                'category': 'memory_management'
            }
        ],
        
        'java': [
            # Command Injection
            {
                'pattern': r'\bRuntime\.getRuntime\(\)\.exec\s*\([^)]*[a-zA-Z_$]',
                'issue': 'Command Injection',
                'severity': 'Critical',
                'description': 'Runtime.exec() can execute system commands',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-78',
                'recommendation': 'Use ProcessBuilder with validated arguments',
                'category': 'command_injection'
            },
            
            # Deserialization
            {
                'pattern': r'\breadObject\s*\([^)]*ObjectInputStream',
                'issue': 'Unsafe Deserialization',
                'severity': 'Critical',
                'description': 'Custom readObject() method may be vulnerable',
                'confidence': 0.8,
                'owasp_category': 'A08:2021-Software and Data Integrity Failures',
                'cwe_id': 'CWE-502',
                'recommendation': 'Implement input validation and use allow-lists for deserialization',
                'category': 'deserialization'
            },
            
            # Reflection
            {
                'pattern': r'\bClass\.forName\s*\([^)]*[a-zA-Z_$]',
                'issue': 'Reflection Injection',
                'severity': 'High',
                'description': 'Dynamic class loading with user input',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-470',
                'recommendation': 'Validate class names against whitelist before dynamic loading',
                'category': 'reflection'
            },
            
            # Path Traversal
            {
                'pattern': r'new\s+File\s*\([^)]*\+.*?[a-zA-Z_$]',
                'issue': 'Path Traversal',
                'severity': 'High',
                'description': 'File path construction with user input',
                'confidence': 0.8,
                'owasp_category': 'A01:2021-Broken Access Control',
                'cwe_id': 'CWE-22',
                'recommendation': 'Validate file paths and use Path.normalize() to prevent traversal',
                'category': 'path_traversal'
            }
        ],
        
        'php': [
            # Code Injection
            {
                'pattern': r'\beval\s*\([^)]*\$_',
                'issue': 'Code Injection via eval()',
                'severity': 'Critical',
                'description': 'eval() with user input can execute arbitrary PHP code',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-95',
                'recommendation': 'Never use eval() with user input. Use safe alternatives or validation',
                'category': 'code_injection'
            },
            
            # Command Injection
            {
                'pattern': r'\b(exec|shell_exec|system|passthru)\s*\([^)]*\$_',
                'issue': 'Command Injection',
                'severity': 'Critical',
                'description': 'Command execution with user input',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-78',
                'recommendation': 'Use escapeshellarg() and validate input before command execution',
                'category': 'command_injection'
            },
            
            # XSS
            {
                'pattern': r'echo\s+\$_(GET|POST|REQUEST)\[',
                'issue': 'Cross-Site Scripting (XSS)',
                'severity': 'High',
                'description': 'Direct output of user input without sanitization',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-79',
                'recommendation': 'Use htmlspecialchars() to escape output: htmlspecialchars($input, ENT_QUOTES)',
                'category': 'xss'
            },
            
            # SQL Injection
            {
                'pattern': r'mysql_query\s*\([^)]*\$_',
                'issue': 'SQL Injection',
                'severity': 'Critical',
                'description': 'SQL query with user input using deprecated mysql_query',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-89',
                'recommendation': 'Use PDO with prepared statements instead of deprecated mysql functions',
                'category': 'sql_injection'
            },
            
            # File Inclusion
            {
                'pattern': r'(include|require)(_once)?\s*\([^)]*\$_',
                'issue': 'File Inclusion Vulnerability',
                'severity': 'Critical',
                'description': 'File inclusion with user input',
                'confidence': 0.9,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-98',
                'recommendation': 'Validate file paths against whitelist and use basename() to prevent traversal',
                'category': 'file_inclusion'
            },
            
            # Cryptographic Issues
            {
                'pattern': r'\bmd5\s*\(\s*\$_(POST|GET|REQUEST)',
                'issue': 'Weak Hash Algorithm (MD5)',
                'severity': 'Medium',
                'description': 'MD5 is cryptographically broken',
                'confidence': 0.8,
                'owasp_category': 'A02:2021-Cryptographic Failures',
                'cwe_id': 'CWE-327',
                'recommendation': 'Use password_hash() for passwords or hash() with SHA-256 for data integrity',
                'category': 'crypto'
            }
        ],
        
        'html': [
            {
                'pattern': r'<script[^>]*src=[\'"][^\'")]*[\'"][^>]*>',
                'issue': 'External Script Loading',
                'severity': 'Medium',
                'description': 'Loading external JavaScript resources',
                'confidence': 0.6,
                'owasp_category': 'A06:2021-Vulnerable and Outdated Components',
                'cwe_id': 'CWE-829',
                'recommendation': 'Use Content Security Policy (CSP) and verify external script integrity',
                'category': 'external_resources'
            },
            {
                'pattern': r'javascript:',
                'issue': 'JavaScript Protocol Usage',
                'severity': 'High',
                'description': 'javascript: protocol can lead to XSS',
                'confidence': 0.8,
                'owasp_category': 'A03:2021-Injection',
                'cwe_id': 'CWE-79',
                'recommendation': 'Use proper event handlers instead of javascript: protocol',
                'category': 'xss'
            }
        ]
    }

