using System.Text.Json;

namespace DZen.P256.Tests;

public class PublishedMultiplicationTests
{
    public record Vector(string Name, string K, string R);
    public static IEnumerable<object[]> Vectors() =>
        JsonSerializer.Deserialize<Vector[]>(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc6979.json")))!
            .Select(vector => new object[] { vector });

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Rfc6979AppendixA25NoncePointCoordinates(Vector vector)
    {
        P256Point.MultiplyGenerator(GroupTests.Sc(vector.K)).GetAffineCoordinates(out var x, out _);
        Assert.Equal(GroupTests.Sc(vector.R), Scalar.FromBytesModOrder(x.ToBytes()));
    }

    [Fact]
    public void Rfc6979PublicKey()
    {
        var secret = GroupTests.Sc("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        var expected = GroupTests.Pt("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6" +
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
        Assert.Equal(expected, P256Point.MultiplyGenerator(secret));
    }
}
