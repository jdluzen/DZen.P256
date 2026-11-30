using System.Numerics;

namespace DZen.P256.Tests;

public class ArithmeticTests
{
    private static readonly BigInteger P = Integer(Convert.FromHexString("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"));
    private static readonly BigInteger N = Integer(Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));
    private static BigInteger Integer(byte[] bytes) => new(bytes, true, true);
    private static byte[] Bytes(BigInteger n)
    {
        byte[] raw = n.ToByteArray(true, true), result = new byte[32];
        raw.CopyTo(result, 32 - raw.Length);
        return result;
    }
    private static FieldElement Field(BigInteger x)
    {
        Assert.True(FieldElement.TryFromCanonicalBytes(Bytes(x), out var value));
        return value;
    }
    private static Scalar Sc(BigInteger x)
    {
        Assert.True(Scalar.TryFromCanonicalBytes(Bytes(x), out var value));
        return value;
    }

    [Fact]
    public void FieldAndScalarArithmeticMatchesIndependentIntegerOracle()
    {
        BigInteger[] edges = [0, 1, 2, ulong.MaxValue, P - 2, P - 1];
        foreach (BigInteger a in edges)
        foreach (BigInteger b in edges)
        {
            Assert.Equal((a + b) % P, Integer((Field(a) + Field(b)).ToBytes()));
            Assert.Equal((a - b + P) % P, Integer((Field(a) - Field(b)).ToBytes()));
            Assert.Equal(a * b % P, Integer((Field(a) * Field(b)).ToBytes()));
            BigInteger s = a % N, t = b % N;
            Assert.Equal((s + t) % N, Integer((Sc(s) + Sc(t)).ToBytes()));
            Assert.Equal((s - t + N) % N, Integer((Sc(s) - Sc(t)).ToBytes()));
            Assert.Equal(s * t % N, Integer((Sc(s) * Sc(t)).ToBytes()));
        }
        var rng = new Random(5903);
        for (int i = 0; i < 80; i++)
        {
            byte[] buffer = new byte[64];
            rng.NextBytes(buffer);
            BigInteger a = Integer(buffer) % P;
            rng.NextBytes(buffer);
            BigInteger b = Integer(buffer) % P;
            Assert.Equal(a * b % P, Integer((Field(a) * Field(b)).ToBytes()));
            Assert.Equal((a + b) % P, Integer((Field(a) + Field(b)).ToBytes()));
            Assert.Equal((a - b + P) % P, Integer((Field(a) - Field(b)).ToBytes()));
            BigInteger s = a % N, t = b % N;
            Assert.Equal(s * t % N, Integer((Sc(s) * Sc(t)).ToBytes()));
            Assert.Equal((s + t) % N, Integer((Sc(s) + Sc(t)).ToBytes()));
            Assert.Equal((s - t + N) % N, Integer((Sc(s) - Sc(t)).ToBytes()));
            Assert.Equal(Integer(buffer) % N, Integer(Scalar.FromWideBytes(buffer).ToBytes()));
            Assert.Equal(Integer(buffer[..48]) % N, Integer(Scalar.FromBytesModOrder(buffer[..48]).ToBytes()));
            if (i < 6)
            {
                Assert.Equal(FieldElement.One, Field(a) * Field(a).Invert());
                Assert.Equal(Scalar.One, Sc(s) * Sc(s).Invert());
                Assert.True(Field(a).Square().TrySqrt(out var root));
                Assert.Equal(Field(a).Square(), root.Square());
            }
        }
    }

    [Fact]
    public void CanonicalBoundariesAndOutputContracts()
    {
        Assert.False(FieldElement.TryFromCanonicalBytes(Bytes(P), out var field));
        Assert.Equal(FieldElement.Zero, field);
        Assert.False(Scalar.TryFromCanonicalBytes(Bytes(N), out var scalar));
        Assert.Equal(Scalar.Zero, scalar);
        Assert.True(Scalar.TryFromCanonicalBytes(Bytes(N - 1), out var last));
        Assert.Equal(Scalar.MinusOne, last);
        Assert.False(Scalar.TryFromCanonicalBytes(new byte[31], out _));
        Assert.False(FieldElement.TryFromCanonicalBytes(new byte[33], out _));
        Assert.Equal(Scalar.Zero, Scalar.FromBytesModOrder([]));
        Assert.Throws<DivideByZeroException>(() => Scalar.Zero.Invert());
        Assert.Throws<DivideByZeroException>(() => FieldElement.Zero.Invert());
        Assert.Throws<ArgumentException>(() => Scalar.FromWideBytes(new byte[63]));
        byte[] destination = Enumerable.Repeat((byte)0xa5, 33).ToArray();
        Scalar.One.WriteBytes(destination);
        Assert.Equal(0xa5, destination[32]);
        Assert.Equal(BigInteger.One, Integer(destination[..32]));
        Assert.Throws<ArgumentException>(() => Scalar.One.WriteBytes(new byte[31]));
    }
}
