using System.Security.Cryptography;
using DZen.P256.Internal;

namespace DZen.P256;

/// <summary>A canonical integer modulo the P-256 group order. Default is zero.</summary>
public readonly struct Scalar : IEquatable<Scalar>
{
    public const int ByteLength = 32;
    public const int WideByteLength = 64;
    private static readonly Modulus Mod = new("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    private readonly Number value;
    private Scalar(Number value) => this.value = value;
    public static Scalar Zero => default;
    public static Scalar One => new(Mod.One);
    public static Scalar MinusOne => Zero - One;
    public bool IsZero => Mod.EqualBit(value, default) == 1;
    public static Scalar FromUInt64(ulong value) => new(Mod.FromUInt64(value));
    public static bool TryFromCanonicalBytes(ReadOnlySpan<byte> bytes, out Scalar result)
    {
        result = default;
        if (bytes.Length != ByteLength) return false;
        bool valid = Mod.TryRead(bytes, false, out var parsed);
        result = new(parsed);
        return valid;
    }
    /// <summary>Reduces exactly 64 big-endian bytes modulo the group order.</summary>
    public static Scalar FromWideBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != WideByteLength) throw new ArgumentException("Expected 64 bytes.", nameof(bytes));
        return new(Mod.Reduce(bytes, false));
    }
    /// <summary>Reduces a big-endian integer modulo the group order; accepts any length, including empty (zero).</summary>
    public static Scalar FromBytesModOrder(ReadOnlySpan<byte> bytes) => new(Mod.Reduce(bytes, false));
    public static Scalar Random()
    {
        Span<byte> bytes = stackalloc byte[ByteLength];
        try
        {
            Scalar result;
            do { RandomNumberGenerator.Fill(bytes); } while (!TryFromCanonicalBytes(bytes, out result));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    public void WriteBytes(Span<byte> destination)
    {
        if (destination.Length < ByteLength) throw new ArgumentException("Destination too short.", nameof(destination));
        Mod.Write(value, destination[..ByteLength], false);
    }
    public byte[] ToBytes() { byte[] bytes = new byte[ByteLength]; WriteBytes(bytes); return bytes; }
    public Scalar Invert()
    {
        if (IsZero) throw new DivideByZeroException("Zero has no inverse.");
        return new(Mod.Invert(value));
    }
    public Scalar Negate() => Zero - this;
    public static Scalar operator +(Scalar a, Scalar b) => new(Mod.Add(a.value, b.value));
    public static Scalar operator -(Scalar a, Scalar b) => new(Mod.Subtract(a.value, b.value));
    public static Scalar operator -(Scalar a) => a.Negate();
    public static Scalar operator *(Scalar a, Scalar b) => new(Mod.Multiply(a.value, b.value));
    public bool Equals(Scalar other) => Mod.EqualBit(value, other.value) == 1;
    public override bool Equals(object? obj) => obj is Scalar other && Equals(other);
    public static bool operator ==(Scalar a, Scalar b) => a.Equals(b);
    public static bool operator !=(Scalar a, Scalar b) => !a.Equals(b);
    public override int GetHashCode() => throw new NotSupportedException("Scalars must not be used as hash keys.");
    public override string ToString() => nameof(Scalar);
}
