# Cybersecurity Incident Response Simulator

## Overview

The Cybersecurity Incident Response Simulator is a Java application that simulates how a Security Operations Center (SOC) processes cybersecurity incidents. The program reads alerts from a CSV file, assigns them to available response units using one of two scheduling algorithms, and continues until all alerts have been investigated.

This project demonstrates object-oriented programming, inheritance, polymorphism, interfaces, file I/O, unit testing, and software design principles.

---

## Features

- Reads cybersecurity alerts from a CSV file
- Supports multiple cybersecurity threat types
- Supports multiple alert severity levels
- Uses specialized response units
- Two scheduling algorithms:
  - First Come Scheduler
  - Priority Scheduler
- Assigns alerts only to available and capable response units
- Tracks alert status throughout the investigation
- Includes comprehensive JUnit and Mockito tests

---

## Project Structure

```
src
├── main
│   └── java
│       └── edu.sandiego.comp305
│           ├── AlertFileReader.java
│           ├── AlertStatus.java
│           ├── CyberSecurityMain.java
│           ├── CyberSecuritySimulator.java
│           ├── FirstComeScheduler.java
│           ├── GeneralSecurityAnalyst.java
│           ├── MalwareAnalyst.java
│           ├── NetworkDefenseUnit.java
│           ├── PriorityScheduler.java
│           ├── ResponseUnit.java
│           ├── Scheduler.java
│           ├── SecurityAlert.java
│           ├── Severity.java
│           └── ThreatType.java
│
└── test
    ├── java
    └── resources
        └── alerts-small.csv
```

---

## Response Units

### General Security Analyst

Handles:

- PHISHING
- SUSPICIOUS_LOGIN

### Malware Analyst

Handles:

- MALWARE

### Network Defense Unit

Handles:

- DDOS
- NETWORK_INTRUSION

---

## Alert Status

Every alert begins in the **WAITING** state.

Possible statuses:

- WAITING
- INVESTIGATING
- RESOLVED
- BLOCKED

---

## Scheduling Algorithms

### First Come Scheduler (-f)

Assigns alerts in the order they are received.

Example:

```
Alert 1
Alert 2
Alert 3
```

Alerts are assigned in this exact order regardless of severity.

---

### Priority Scheduler (-p)

Assigns alerts based on severity.

Priority order:

```
CRITICAL
HIGH
MEDIUM
LOW
```

Critical alerts are always assigned before lower-priority alerts.

---

## CSV Format

Each alert consists of four comma-separated values:

```
THREAT_TYPE,SEVERITY,SOURCE_ADDRESS,TARGET_SYSTEM
```

Example:

```csv
PHISHING,LOW,192.168.1.5,email-server
MALWARE,HIGH,10.0.0.8,file-server
SUSPICIOUS_LOGIN,CRITICAL,10.0.0.12,account-server
```

---

## Running the Program

Build the project:

```bash
./gradlew clean build
```

Run using the First Come Scheduler:

```bash
java -cp build/classes/java/main:build/resources/test \
edu.sandiego.comp305.CyberSecurityMain \
alerts-small.csv \
-f \
2 \
1 \
1
```

Run using the Priority Scheduler:

```bash
java -cp build/classes/java/main:build/resources/test \
edu.sandiego.comp305.CyberSecurityMain \
alerts-small.csv \
-p \
2 \
1 \
1
```

---

## Command Line Arguments

```
java CyberSecurityMain
<alert-file>
<-f|-p>
<general-security-analysts>
<malware-analysts>
<network-defense-units>
```

Example:

```
alerts-small.csv -f 2 1 1
```

Meaning:

| Argument | Description |
|----------|-------------|
| alerts-small.csv | Input CSV containing alerts |
| -f | First Come Scheduler |
| -p | Priority Scheduler |
| 2 | Number of General Security Analysts |
| 1 | Number of Malware Analysts |
| 1 | Number of Network Defense Units |

---

## Running Tests

Run all tests:

```bash
./gradlew test
```

Clean and rebuild:

```bash
./gradlew clean build
```

Run a single test class:

```bash
./gradlew test --tests "edu.sandiego.comp305.SecurityAlertTest"
```

---

## Design Principles

### Encapsulation

Each class manages its own internal data using private fields and public methods.

### Inheritance

Specialized response units inherit common functionality from the `ResponseUnit` class.

### Polymorphism

Schedulers work with `ResponseUnit` objects without needing to know their specific implementation.

### Abstraction

The `Scheduler` interface allows different scheduling algorithms to be swapped without changing the simulator.

---

## SOLID Principles

### Single Responsibility Principle

Each class has one clearly defined responsibility.

Examples:

- `AlertFileReader` reads alert files.
- `SecurityAlert` stores alert information.
- `ResponseUnit` manages investigations.
- `Scheduler` assigns alerts.

### Open/Closed Principle

New scheduler or response unit types can be added without modifying existing classes.

### Liskov Substitution Principle

Any subclass of `ResponseUnit` can replace another wherever a `ResponseUnit` is expected.

### Interface Segregation Principle

The simulator depends only on the methods defined by the `Scheduler` interface.

### Dependency Inversion Principle

The simulator depends on the `Scheduler` abstraction rather than concrete scheduler implementations.

---

## Technologies Used

- Java 26
- Gradle 9.4
- JUnit
- Mockito
- Byte Buddy
- VS Code

---

## Example Workflow

```
Read CSV File
      │
      ▼
Create Security Alerts
      │
      ▼
Create Response Units
      │
      ▼
Choose Scheduler
      │
      ▼
Assign Alerts
      │
      ▼
Investigate Alerts
      │
      ▼
Resolve or Block Alerts
      │
      ▼
Simulation Complete
```

---

## Team Members

- Travis Welfle
- Cindy Sumair
- Kassandra

---

## Future Improvements

- Additional response unit types
- Additional threat categories
- Randomized alert generation
- Performance statistics
- Graphical user interface (GUI)
- Multi-threaded alert processing

---

## License

This project was developed for **COMP 305 – Software Design and Development** at the **University of San Diego** as an educational software engineering project.