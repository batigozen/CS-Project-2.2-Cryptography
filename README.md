Group Chat Encryption Scalability Study
# Introduction
This project investigates how different encryption schemes perform in a group chat environment as the number of users increases. In secure group messaging, understanding the impact of encryption on message latency, computational efficiency, and scalability is crucial. While various encryption protocols offer strong security guarantees, their performance under increasing group sizes is not always well understood, potentially leading to delays or high computational costs.

This study specifically focuses on benchmarking four prominent encryption algorithms: AES-GCM, Double Ratchet, TreeKEM (MLS), and Hybrid (AES + RSA/ECIES). Each of these methods presents unique advantages and challenges, particularly concerning key management.

# The Challenge

Despite the availability of robust encryption protocols, there's a significant gap in understanding their performance characteristics when applied to large-scale group messaging. Protocols renowned for their security might struggle with efficiency as group sizes grow, leading to bottlenecks and degraded user experience.
Key Encryption Methods and Their Challenges

 - AES-GCM: Known for its efficient encryption, AES-GCM faces challenges in secure key distribution within a group setting.
 - Double Ratchet: This protocol offers strong forward secrecy and post-compromise security, but it introduces computational overhead, especially in group contexts.
- TreeKEM (MLS): Designed specifically for group messaging, TreeKEM (Message Layer Security) optimizes rekeying for scalability, aiming to reduce overhead in large groups.
 - Hybrid Encryption (AES + ECIES): This approach combines the speed of AES for data encryption with the security of ECIES (Elliptic Curve Integrated Encryption Scheme) for key exchange, seeking a balance between performance and robust security.

# Project Goals

By simulating a group chat environment and benchmarking these encryption methods, this study aims to provide valuable insights into their real-world performance. Our primary objectives are to answer the following questions:

1. How does encryption overhead scale with the number of users in a group chat environment across different encryption algorithms (AES-GCM, Double Ratchet, TreeKEM, Hybrid AES+RSA/ECIES)?
2. Which encryption method provides the best balance of security, computational efficiency, and scalability for large-scale secure group messaging?
3. How do group size, input variables, and encryption algorithms impact key management efficiency, message propagation time, and overall system performance?