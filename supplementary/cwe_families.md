# Most frequent CWEs grouped by weakness family

Supplementary material accompanying the article on security weaknesses and vulnerabilities in open-source AI libraries (Results section, summary of the weakness analysis). It consolidates the most frequent CWE entries as a guide for prioritizing security efforts. Each entry is directly reported by at least one of CodeQL, Dependabot, Semgrep SSC, or Semgrep SAST in the corpus (non-empty `sources` tag); CWEs that appear in the graph only as inherited Pillar/Category ancestors are excluded.

Abstraction level: (P) Pillar, (CL) Class, (B) Base, (VA) Variant.

## Access control weaknesses

- (CL) CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- (P) CWE-284: Improper Access Control
- (CL) CWE-287: Improper Authentication
- (CL) CWE-345: Insufficient Verification of Data Authenticity

## Cryptography weaknesses

- (CL) CWE-311: Missing Encryption of Sensitive Data
- (VA) CWE-315: Cleartext Storage of Sensitive Information in a Cookie
- (B) CWE-328: Use of Weak Hash
- (CL) CWE-326: Inadequate Encryption Strength
- (B) CWE-798: Use of Hard-coded Credentials (see the article's section on exposed credentials)

## Input/output validation weaknesses

- (CL) CWE-20: Improper Input Validation
- (CL) CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component (Injection)
- (CL) CWE-77: Improper Neutralization of Special Elements used in a Command ('Command Injection')
- (B) CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
- (B) CWE-94: Improper Control of Generation of Code ('Code Injection')
- (VA) CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers (HTTP Request/Response Splitting)
- (B) CWE-117: Improper Output Neutralization for Logs
- (VA) CWE-129: Improper Validation of Array Index
- (B) CWE-134: Use of Externally-Controlled Format String
- (B) CWE-184: Incomplete List of Disallowed Inputs
- (CL) CWE-346: Origin Validation Error
- (B) CWE-611: Improper Restriction of XML External Entity Reference ('XXE')
- (B) CWE-824: Access of Uninitialized Pointer
- (CL) CWE-913: Improper Control of Dynamically-Managed Code Resources
- (B) CWE-1284: Improper Validation of Specified Quantity in Input
- (B) CWE-1286: Improper Validation of Syntactic Correctness of Input
- (B) CWE-1289: Improper Validation of Unsafe Equivalence in Input

## Memory management weaknesses

- (CL) CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
- (B) CWE-120: Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')
- (B) CWE-125: Out-of-bounds Read
- (VA) CWE-126: Buffer Over-read
- (VA) CWE-415: Double Free
- (VA) CWE-416: Use After Free
- (B) CWE-476: NULL Pointer Dereference
- (CL) CWE-665: Improper Initialization
- (CL) CWE-672: Operation on a Resource after Expiration or Release
- (CL) CWE-704: Incorrect Type Conversion or Cast
- (B) CWE-787: Out-of-bounds Write
- (VA) CWE-789: Memory Allocation with Excessive Size Value

## Numeric weaknesses

- (B) CWE-190: Integer Overflow or Wraparound
- (P) CWE-682: Incorrect Calculation

## Path error weaknesses

- (B) CWE-22: Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)
- (B) CWE-23: Relative Path Traversal
- (B) CWE-36: Absolute Path Traversal
- (B) CWE-41: Improper Resolution of Path Equivalence
- (B) CWE-59: Improper Link Resolution Before File Access ('Link Following')
- (B) CWE-73: External Control of File Name or Path
- (B) CWE-470: Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')
- (CL) CWE-706: Use of Incorrectly-Resolved Name or Reference

## Resource management weaknesses

- (CL) CWE-362: Race Condition
- (CL) CWE-400: Uncontrolled Resource Consumption
- (CL) CWE-404: Improper Resource Shutdown or Release
- (CL) CWE-405: Asymmetric Resource Consumption (Amplification)
- (CL) CWE-407: Inefficient Algorithmic Complexity
- (CL) CWE-668: Exposure of Resource to Wrong Sphere
- (CL) CWE-674: Uncontrolled Recursion
- (CL) CWE-754: Improper Check for Unusual or Exceptional Conditions
- (B) CWE-770: Allocation of Resources Without Limits or Throttling
- (CL) CWE-922: Insecure Storage of Sensitive Information

## Software development weaknesses

- (CL) CWE-441: Unintended Proxy or Intermediary ('Confused Deputy')
- (CL) CWE-436: Interpretation Conflict
- (CL) CWE-636: Not Failing Securely ('Failing Open')
- (CL) CWE-662: Improper Synchronization
- (CL) CWE-669: Incorrect Resource Transfer Between Spheres
- (P) CWE-693: Protection Mechanism Failure
- (P) CWE-697: Incorrect Comparison
- (P) CWE-703: Improper Check or Handling of Exceptional Conditions
- (CL) CWE-755: Improper Handling of Exceptional Conditions
- (CL) CWE-1357: Reliance on Insufficiently Trustworthy Component
