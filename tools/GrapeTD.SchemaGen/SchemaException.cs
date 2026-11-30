namespace GrapeTD.SchemaGen;

/// <summary>A failure that makes generation impossible because the pinned inputs are missing or inconsistent.</summary>
internal sealed class SchemaException(string message) : Exception(message);
