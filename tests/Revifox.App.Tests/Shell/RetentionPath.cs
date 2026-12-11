using System.Collections;
using System.Reflection;

namespace Revifox.App.Tests.Shell;

/// <summary>
/// Failure diagnostics for the language-switch retention tests: a bounded breadth-first walk over object references, starting at static fields and a few known
/// roots, that names the first chain of fields leading to an object that should have been collected. It runs only when an assertion is about to fail, and costs nothing otherwise.
/// shortcut: reflection over instance and static fields only (no stack, handle or native roots), so "no path found" means "not held by managed fields", not "not held".
/// </summary>
internal static class RetentionPath
{
    private const int MaxObjects = 100_000;

    public static string Describe(IEnumerable<object> targets, IEnumerable<Assembly> assemblies, params object?[] roots)
    {
        var wanted = new HashSet<object>(targets, ReferenceEqualityComparer.Instance);
        if (wanted.Count == 0) return "";
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var queue = new Queue<(object Node, string Path)>();
        foreach (var root in roots) if (root is not null) queue.Enqueue((root, root.GetType().Name));
        foreach (var type in assemblies.SelectMany(SafeTypes))
        {
            foreach (var f in type.GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            {
                if (f.FieldType.IsPrimitive || f.FieldType.IsPointer || f.FieldType.ContainsGenericParameters || f.DeclaringType!.ContainsGenericParameters || f.IsLiteral) continue;
                object? value;
                try { value = f.GetValue(null); } catch (Exception) { continue; }
                if (value is not null) queue.Enqueue((value, type.FullName + "." + f.Name));
            }
        }
        var found = new List<string>();
        while (queue.Count > 0 && seen.Count < MaxObjects && found.Count < 3)
        {
            var (node, path) = queue.Dequeue();
            var type = node.GetType();
            if (type.IsPrimitive || node is string || node is Pointer || !seen.Add(node)) continue;
            if (wanted.Contains(node)) { found.Add(path + " -> " + type.Name); continue; }
            if (node is IntPtr or UIntPtr or Delegate { Target: null }) continue;
            if (node is Delegate d) { queue.Enqueue((d.Target!, path + ".Target")); continue; }
            if (node is Array array && !type.GetElementType()!.IsValueType) { var i = 0; foreach (var item in array) { if (item is not null) queue.Enqueue((item, path + $"[{i}]")); i++; } continue; }
            for (var t = type; t is not null && t != typeof(object); t = t.BaseType)
            {
                foreach (var f in t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
                {
                    if (f.FieldType.IsPrimitive || f.FieldType.IsPointer || f.FieldType == typeof(string) || typeof(WeakReference).IsAssignableFrom(f.FieldType)) continue;
                    object? value;
                    try { value = f.GetValue(node); } catch (Exception) { continue; }
                    if (value is not null) queue.Enqueue((value, path + "." + f.Name));
                }
            }
        }
        return found.Count == 0 ? $" Retention walk: no managed-field path found among {seen.Count} objects." : " Retention paths: " + string.Join(" | ", found);
    }

    private static IEnumerable<Type> SafeTypes(Assembly a)
    {
        try { return a.GetTypes(); } catch (ReflectionTypeLoadException e) { return e.Types.Where(t => t is not null)!; }
    }
}
