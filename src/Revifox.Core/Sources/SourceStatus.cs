namespace Revifox.Core;

/// <summary>
/// Stored as int in SQLite: append new values only, never renumber.
/// For registry reads: NotAvailable = absent key/value or wrong value type; ReadError = an I/O failure while reading (the data is unknown, not absent);
/// AccessDenied = denied. Consumers that diff a list against the last one must treat ReadError and AccessDenied as "incomplete".
/// </summary>
public enum SourceStatus { Ok, AccessDenied, LogMissing, NotAvailable, ReadError }
