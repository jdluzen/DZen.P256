using System.Security.Cryptography;

namespace DZen.P256.Tests;

public class GroupTests
{
    internal static Scalar Sc(string hex)
    {
        Assert.True(Scalar.TryFromCanonicalBytes(Convert.FromHexString(hex), out var scalar));
        return scalar;
    }
    internal static P256Point Pt(string hex)
    {
        Assert.True(P256Point.TryFromBytes(Convert.FromHexString(hex), out var point));
        return point;
    }

    [Fact]
    public void Rfc5903Section81BothPublicKeysAndBothSharedPoints()
    {
        Scalar i = Sc("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
        Scalar r = Sc("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
        P256Point pi = Pt("04DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180" +
            "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");
        P256Point pr = Pt("04D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63" +
            "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");
        P256Point shared = Pt("04D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE" +
            "522BDE0AF0D8585B8DEF9C183B5AE38F50235206A8674ECB5D98EDB20EB153A2");
        Assert.Equal(pi, P256Point.MultiplyGenerator(i));
        Assert.Equal(pr, P256Point.MultiplyGenerator(r));
        Assert.Equal(shared, pi.Multiply(r));
        Assert.Equal(shared, pr.Multiply(i));
    }

    [Fact]
    public void GroupLawsAndExceptionalCases()
    {
        var g = P256Point.Generator;
        var zero = P256Point.Identity;
        Assert.Equal(g, zero + g);
        Assert.Equal(g, g + zero);
        Assert.Equal(zero, zero + zero);
        Assert.Equal(zero, zero.Double());
        Assert.Equal(zero, g + -g);
        Assert.Equal(g.Double(), g + g);
        Assert.Equal(g.Multiply(Scalar.FromUInt64(15)),
            g.Multiply(Scalar.FromUInt64(7)) + g.Multiply(Scalar.FromUInt64(8)));
        Assert.Equal(zero, g.Multiply(Scalar.Zero));
        Assert.Equal(zero, zero.Multiply(Scalar.FromUInt64(13)));
        Assert.Equal(-g, g.Multiply(Scalar.MinusOne));
        Assert.True((g.Multiply(Scalar.MinusOne) + g).IsIdentity);
        Assert.NotEqual(g, zero);
        Assert.Throws<InvalidOperationException>(() => default(P256Point).ToBytes());
        Assert.Throws<InvalidOperationException>(() => default(P256Point) + g);
        Assert.Throws<InvalidOperationException>(() => zero.GetAffineCoordinates(out _, out _));
    }

    [Fact]
    public void StrictSec1Encodings()
    {
        var g = P256Point.Generator;
        Assert.Equal(g, Pt(Convert.ToHexString(g.ToBytes())));
        Assert.Equal(g, Pt(Convert.ToHexString(g.ToBytes(false))));
        Assert.Equal(new byte[] { 0 }, P256Point.Identity.ToBytes());
        Assert.Equal(P256Point.Identity, Pt("00"));
        byte[] invalid = g.ToBytes();
        invalid[0] = 6;
        Assert.False(P256Point.TryFromBytes(invalid, out _));
        invalid = Convert.FromHexString("02FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
        Assert.False(P256Point.TryFromBytes(invalid, out _));
        Assert.False(P256Point.TryFromBytes([0, 0], out _));
        Assert.False(P256Point.TryFromBytes([], out _));
        Assert.False(P256Point.TryFromBytes(new byte[65], out _));
        invalid = g.ToBytes(false);
        invalid[^1] ^= 1;
        Assert.False(P256Point.TryFromBytes(invalid, out _));
        byte[] destination = Enumerable.Repeat((byte)0xa5, 66).ToArray();
        g.WriteBytes(destination, false);
        Assert.Equal(0xa5, destination[65]);
        Assert.Throws<ArgumentException>(() => g.WriteBytes(new byte[32]));
    }

    [Fact]
    public void FixedAndVariableBaseMultiplicationMatchesPlatformProvider()
    {
        for (int i = 0; i < 12; i++)
        {
            using var a = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            using var b = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            ECParameters pa = a.ExportParameters(true), pb = b.ExportParameters(true);
            Assert.True(Scalar.TryFromCanonicalBytes(pa.D!, out var da));
            Assert.True(Scalar.TryFromCanonicalBytes(pb.D!, out var db));
            var qa = P256Point.MultiplyGenerator(da);
            var qb = P256Point.MultiplyGenerator(db);
            byte[] encoded = [4, .. pa.Q.X!, .. pa.Q.Y!];
            Assert.Equal(encoded, qa.ToBytes(false));
            Assert.Equal(new byte[] { 4 }.Concat(pb.Q.X!).Concat(pb.Q.Y!).ToArray(), qb.ToBytes(false));
            qa.Multiply(db).GetAffineCoordinates(out var shared, out _);
            Assert.Equal(a.DeriveRawSecretAgreement(b.PublicKey), shared.ToBytes());
            Assert.Equal(qa.Multiply(db), qb.Multiply(da));
            Assert.Equal(qa + qb, P256Point.MultiplyGenerator(da + db));
        }
    }
}
