using System.Text.Json;

namespace DZen.P256.Tests;

public class RustCryptoInteropTests
{
    private static byte[] Bytes(JsonElement value, string name) =>
        Convert.FromHexString(value.GetProperty(name).GetString()!);

    private static Scalar ScalarFrom(JsonElement value, string name)
    {
        Assert.True(Scalar.TryFromCanonicalBytes(Bytes(value, name), out var scalar), name);
        return scalar;
    }

    private static P256Point PointFrom(JsonElement value, string name)
    {
        Assert.True(P256Point.TryFromBytes(Bytes(value, name), out var point), name);
        return point;
    }

    private static FieldElement FieldFrom(JsonElement value, string name)
    {
        Assert.True(FieldElement.TryFromCanonicalBytes(Bytes(value, name), out var field), name);
        return field;
    }

    [Fact]
    public void RustCryptoDifferentialVectors()
    {
        using var fixture = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Vectors", "rustcrypto-p256.json")));
        foreach (JsonElement c in fixture.RootElement.GetProperty("cases").EnumerateArray())
        {
            Scalar a = ScalarFrom(c, "a"), b = ScalarFrom(c, "b");
            Assert.Equal(Bytes(c, "a"), a.ToBytes());
            Assert.Equal(Bytes(c, "b"), b.ToBytes());
            Assert.Equal(Bytes(c, "add"), (a + b).ToBytes());
            Assert.Equal(Bytes(c, "subtract"), (a - b).ToBytes());
            Assert.Equal(Bytes(c, "multiply"), (a * b).ToBytes());
            Assert.Equal(Bytes(c, "negate"), (-a).ToBytes());
            if (a.IsZero)
                Assert.Throws<DivideByZeroException>(() => a.Invert());
            else
                Assert.Equal(Bytes(c, "inverse"), a.Invert().ToBytes());
            byte[] wide = Bytes(c, "wide");
            Assert.Equal(Bytes(c, "wideReduced"), Scalar.FromWideBytes(wide).ToBytes());
            Assert.Equal(Bytes(c, "wideReduced"), Scalar.FromBytesModOrder(wide).ToBytes());
            Assert.Equal(Bytes(c, "reduced48"), Scalar.FromBytesModOrder(wide.AsSpan(0, 48)).ToBytes());

            P256Point p = PointFrom(c, "p"), q = PointFrom(c, "q");
            Assert.Equal(p, PointFrom(c, "pUncompressed"));
            Assert.Equal(Bytes(c, "p"), p.ToBytes());
            Assert.Equal(Bytes(c, "pUncompressed"), p.ToBytes(false));
            Assert.Equal(Bytes(c, "p"), P256Point.MultiplyGenerator(a).ToBytes());
            Assert.Equal(Bytes(c, "q"), P256Point.MultiplyGenerator(b).ToBytes());
            Assert.Equal(Bytes(c, "sum"), (p + q).ToBytes());
            Assert.Equal(Bytes(c, "difference"), (p - q).ToBytes());
            Assert.Equal(Bytes(c, "double"), p.Double().ToBytes());
            Assert.Equal(Bytes(c, "negative"), (-p).ToBytes());
            Assert.Equal(Bytes(c, "product"), p.Multiply(b).ToBytes());
        }

        foreach (JsonElement c in fixture.RootElement.GetProperty("fieldCases").EnumerateArray())
        {
            FieldElement x = FieldFrom(c, "x"), y = FieldFrom(c, "y");
            Assert.Equal(Bytes(c, "x"), x.ToBytes());
            Assert.Equal(Bytes(c, "add"), (x + y).ToBytes());
            Assert.Equal(Bytes(c, "subtract"), (x - y).ToBytes());
            Assert.Equal(Bytes(c, "multiply"), (x * y).ToBytes());
            Assert.Equal(Bytes(c, "square"), x.Square().ToBytes());
            Assert.Equal(Bytes(c, "negate"), (-x).ToBytes());
            if (x.IsZero)
                Assert.Throws<DivideByZeroException>(() => x.Invert());
            else
                Assert.Equal(Bytes(c, "inverse"), x.Invert().ToBytes());
            bool hasRoot = x.TrySqrt(out var root);
            Assert.Equal(c.GetProperty("sqrt").ValueKind != JsonValueKind.Null, hasRoot);
            if (hasRoot)
            {
                FieldElement reference = FieldFrom(c, "sqrt");
                Assert.True(root == reference || root == -reference);
                Assert.Equal(x, root.Square());
            }
        }

        foreach (JsonElement c in fixture.RootElement.GetProperty("scalarEncodings").EnumerateArray())
            Assert.Equal(c.GetProperty("valid").GetBoolean(), Scalar.TryFromCanonicalBytes(Bytes(c, "bytes"), out _));
        foreach (JsonElement c in fixture.RootElement.GetProperty("fieldEncodings").EnumerateArray())
            Assert.Equal(c.GetProperty("valid").GetBoolean(), FieldElement.TryFromCanonicalBytes(Bytes(c, "bytes"), out _));
        foreach (JsonElement c in fixture.RootElement.GetProperty("pointEncodings").EnumerateArray())
            Assert.Equal(c.GetProperty("valid").GetBoolean(), P256Point.TryFromBytes(Bytes(c, "bytes"), out _));
    }
}
