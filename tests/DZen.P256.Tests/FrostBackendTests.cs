using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DZen.P256.Tests;

public class FrostBackendTests
{
    private const string Context = "FROST-P256-SHA256-v1";
    private static byte[] Concat(params byte[][] arrays) => arrays.SelectMany(x => x).ToArray();
    private static byte[] Hash(string label, byte[] input) => SHA256.HashData(Concat(Encoding.ASCII.GetBytes(Context + label), input));
    // RFC 9380 expand_message_xmd with SHA-256, L=48, count=1.
    private static Scalar HashScalar(string label, byte[] input)
    {
        byte[] dst = Encoding.ASCII.GetBytes(Context + label);
        byte[] dstPrime = [.. dst, (byte)dst.Length];
        byte[] b0 = SHA256.HashData(Concat(new byte[64], input, [0, 48, 0], dstPrime));
        byte[] b1 = SHA256.HashData(Concat(b0, [1], dstPrime));
        byte[] xor = b0.Zip(b1, (a, b) => (byte)(a ^ b)).ToArray();
        byte[] b2 = SHA256.HashData(Concat(xor, [2], dstPrime));
        return Scalar.FromBytesModOrder(Concat(b1, b2[..16]));
    }

    [Fact]
    public void Rfc9591AppendixE4AllIntermediateAndFinalValues()
    {
        var vector = JsonSerializer.Deserialize<Dictionary<string, string>>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9591.json")))!;
        byte[] Get(string name) => Convert.FromHexString(vector[name]);
        Scalar Sc(string name)
        {
            Assert.True(Scalar.TryFromCanonicalBytes(Get(name), out var result));
            return result;
        }
        byte[] pk = Get("group_public_key"), message = Get("message");
        Assert.Equal(pk, P256Point.MultiplyGenerator(Sc("group_secret_key")).ToBytes());
        var ids = new[] { 1, 3 };
        var d = new Scalar[2];
        var e = new Scalar[2];
        var dc = new P256Point[2];
        var ec = new P256Point[2];
        var rho = new Scalar[2];
        byte[][] encodings = new byte[2][];
        for (int j = 0; j < 2; j++)
        {
            string p = $"P{ids[j]} ";
            d[j] = HashScalar("nonce", Concat(Get(p + "hiding_nonce_randomness"), Get(p + "participant_share")));
            e[j] = HashScalar("nonce", Concat(Get(p + "binding_nonce_randomness"), Get(p + "participant_share")));
            Assert.Equal(Sc(p + "hiding_nonce"), d[j]);
            Assert.Equal(Sc(p + "binding_nonce"), e[j]);
            dc[j] = P256Point.MultiplyGenerator(d[j]);
            ec[j] = P256Point.MultiplyGenerator(e[j]);
            Assert.Equal(Get(p + "hiding_nonce_commitment"), dc[j].ToBytes());
            Assert.Equal(Get(p + "binding_nonce_commitment"), ec[j].ToBytes());
            encodings[j] = Concat(Scalar.FromUInt64((ulong)ids[j]).ToBytes(), dc[j].ToBytes(), ec[j].ToBytes());
        }
        P256Point groupCommitment = P256Point.Identity;
        for (int j = 0; j < 2; j++)
        {
            byte[] input = Concat(pk, Hash("msg", message), Hash("com", Concat(encodings)),
                Scalar.FromUInt64((ulong)ids[j]).ToBytes());
            Assert.Equal(Get($"P{ids[j]} binding_factor_input"), input);
            rho[j] = HashScalar("rho", input);
            Assert.Equal(Sc($"P{ids[j]} binding_factor"), rho[j]);
            groupCommitment += dc[j] + ec[j].Multiply(rho[j]);
        }
        Scalar challenge = HashScalar("chal", Concat(groupCommitment.ToBytes(), pk, message));
        Scalar total = Scalar.Zero;
        for (int j = 0; j < 2; j++)
        {
            Scalar id = Scalar.FromUInt64((ulong)ids[j]), other = Scalar.FromUInt64((ulong)ids[1 - j]);
            Scalar lambda = other * (other - id).Invert();
            Scalar share = d[j] + e[j] * rho[j] + lambda * Sc($"P{ids[j]} participant_share") * challenge;
            Assert.Equal(Sc($"P{ids[j]} sig_share"), share);
            total += share;
        }
        Assert.Equal(Get("sig"), Concat(groupCommitment.ToBytes(), total.ToBytes()));
        Assert.True(P256Point.TryFromBytes(pk, out var publicPoint));
        Assert.Equal(P256Point.MultiplyGenerator(total), groupCommitment + publicPoint.Multiply(challenge));
    }
}
