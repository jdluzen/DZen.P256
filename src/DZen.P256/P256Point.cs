using System.Security.Cryptography;

namespace DZen.P256;

/// <summary>A P-256 point with SEC 1 encodings. Default is invalid, not the identity.</summary>
public readonly struct P256Point : IEquatable<P256Point>
{
    public const int CompressedByteLength = 33;
    public const int UncompressedByteLength = 65;
    private readonly FieldElement x, y, z;
    private readonly bool initialized;
    private static readonly FieldElement A = -FieldElement.FromUInt64(3);
    private static readonly FieldElement B = Constant("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
    private static readonly P256Point generator = new(
        Constant("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
        Constant("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"), FieldElement.One);

    private P256Point(FieldElement x, FieldElement y, FieldElement z)
    {
        this.x = x; this.y = y; this.z = z; initialized = true;
    }
    private static FieldElement Constant(string hex)
    {
        if (!FieldElement.TryFromCanonicalBytes(Convert.FromHexString(hex), out var value))
            throw new InvalidOperationException("Invalid curve constant.");
        return value;
    }
    public static P256Point Identity => new(FieldElement.Zero, FieldElement.One, FieldElement.Zero);
    public static P256Point Generator => generator;
    private void Validate()
    {
        if (!initialized) throw new InvalidOperationException("default(P256Point) is invalid.");
    }
    public bool IsIdentity { get { Validate(); return z.IsZero; } }

    /// <summary>Validates an affine point. Cofactor is one, so valid points are in the prime-order group.</summary>
    public static bool TryFromAffineCoordinates(FieldElement x, FieldElement y, out P256Point point)
    {
        point = default;
        if (y.Square() != x.Square() * x + A * x + B) return false;
        point = new(x, y, FieldElement.One);
        return true;
    }
    /// <summary>Parses canonical SEC 1 compressed, uncompressed or single-byte infinity encodings. Public data only.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> bytes, out P256Point point)
    {
        point = default;
        if (bytes.Length == 1 && bytes[0] == 0) { point = Identity; return true; }
        if (bytes.Length == CompressedByteLength && (bytes[0] == 2 || bytes[0] == 3))
        {
            if (!FieldElement.TryFromCanonicalBytes(bytes[1..], out var x)) return false;
            if (!(x.Square() * x + A * x + B).TrySqrt(out var y)) return false;
            y = FieldElement.Select(y, -y, y.Parity ^ (ulong)(bytes[0] & 1));
            if (y.Parity != (ulong)(bytes[0] & 1)) return false;
            point = new(x, y, FieldElement.One);
            return true;
        }
        if (bytes.Length == UncompressedByteLength && bytes[0] == 4 &&
            FieldElement.TryFromCanonicalBytes(bytes.Slice(1, 32), out var ux) &&
            FieldElement.TryFromCanonicalBytes(bytes.Slice(33, 32), out var uy))
            return TryFromAffineCoordinates(ux, uy, out point);
        return false;
    }
    public void GetAffineCoordinates(out FieldElement affineX, out FieldElement affineY)
    {
        Validate();
        if (IsIdentity) throw new InvalidOperationException("Infinity has no affine coordinates.");
        FieldElement inverse = z.Invert(), square = inverse.Square();
        affineX = x * square;
        affineY = y * square * inverse;
    }
    public void WriteBytes(Span<byte> destination, bool compressed = true)
    {
        Validate();
        int length = IsIdentity ? 1 : compressed ? CompressedByteLength : UncompressedByteLength;
        if (destination.Length < length) throw new ArgumentException("Destination too short.", nameof(destination));
        if (IsIdentity) { destination[0] = 0; return; }
        GetAffineCoordinates(out var ax, out var ay);
        destination[0] = compressed ? (byte)(2 | ay.Parity) : (byte)4;
        ax.WriteBytes(destination[1..]);
        if (!compressed) ay.WriteBytes(destination[33..]);
    }
    public byte[] ToBytes(bool compressed = true)
    {
        Validate();
        byte[] bytes = new byte[IsIdentity ? 1 : compressed ? CompressedByteLength : UncompressedByteLength];
        WriteBytes(bytes, compressed);
        return bytes;
    }

    private static P256Point Select(P256Point a, P256Point b, ulong bit) =>
        new(FieldElement.Select(a.x, b.x, bit), FieldElement.Select(a.y, b.y, bit), FieldElement.Select(a.z, b.z, bit));

    public static P256Point Add(P256Point p, P256Point q)
    {
        p.Validate(); q.Validate();
        FieldElement zz1 = p.z.Square(), zz2 = q.z.Square();
        FieldElement u1 = p.x * zz2, u2 = q.x * zz1;
        FieldElement s1 = p.y * q.z * zz2, s2 = q.y * p.z * zz1;
        FieldElement h = u2 - u1, r = s2 - s1, hh = h.Square(), hhh = h * hh, v = u1 * hh;
        FieldElement rx = r.Square() - hhh - v - v;
        var result = new P256Point(rx, r * (v - rx) - s1 * hhh, h * p.z * q.z);
        // The Jacobian formula is incomplete. Select all exceptional results
        // without branching on intermediate coordinates or scalar bits.
        result = Select(result, Identity, h.ZeroBit);
        result = Select(result, p.Double(), h.ZeroBit & r.ZeroBit);
        result = Select(result, q, p.z.ZeroBit);
        return Select(result, p, q.z.ZeroBit);
    }
    public P256Point Double()
    {
        Validate();
        FieldElement xx = x.Square(), yy = y.Square(), yyyy = yy.Square(), zz = z.Square();
        FieldElement s = (x + yy).Square() - xx - yyyy;
        s += s;
        FieldElement m = xx + xx + xx + A * zz.Square();
        FieldElement rx = m.Square() - s - s;
        FieldElement eight = yyyy + yyyy;
        eight += eight; eight += eight;
        var result = new P256Point(rx, m * (s - rx) - eight, (y + z).Square() - yy - zz);
        return Select(result, Identity, z.ZeroBit | y.ZeroBit);
    }
    public P256Point Negate() { Validate(); return new(x, -y, z); }
    public P256Point Multiply(Scalar scalar)
    {
        Validate();
        Span<byte> bytes = stackalloc byte[Scalar.ByteLength];
        scalar.WriteBytes(bytes);
        try
        {
            P256Point result = Identity;
            for (int i = 255; i >= 0; i--)
            {
                result = result.Double();
                result = Select(result, Add(result, this), (ulong)((bytes[31 - i / 8] >> (i % 8)) & 1));
            }
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    public static P256Point MultiplyGenerator(Scalar scalar) => Generator.Multiply(scalar);
    public static P256Point operator +(P256Point a, P256Point b) => Add(a, b);
    public static P256Point operator -(P256Point a, P256Point b) => Add(a, b.Negate());
    public static P256Point operator -(P256Point a) => a.Negate();
    public bool Equals(P256Point other)
    {
        Validate(); other.Validate();
        FieldElement zz1 = z.Square(), zz2 = other.z.Square();
        ulong coordinates = (x * zz2).EqualsBit(other.x * zz1) &
            (y * zz2 * other.z).EqualsBit(other.y * zz1 * z);
        return ((z.ZeroBit & other.z.ZeroBit) | ((z.ZeroBit ^ 1) & (other.z.ZeroBit ^ 1) & coordinates)) == 1;
    }
    public override bool Equals(object? obj) => obj is P256Point other && Equals(other);
    public static bool operator ==(P256Point a, P256Point b) => a.Equals(b);
    public static bool operator !=(P256Point a, P256Point b) => !a.Equals(b);
    public override int GetHashCode() => throw new NotSupportedException("Points must not be used as hash keys.");
    public override string ToString() => nameof(P256Point);
}
