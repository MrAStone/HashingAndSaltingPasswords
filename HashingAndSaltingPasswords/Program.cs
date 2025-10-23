
//https://code-maze.com/csharp-hashing-salting-passwords-best-practices/

using System.Security.Cryptography;

namespace HashingAndSaltingPasswords
{
    internal class Program
    {
        const int KeySize = 128;
        const int iterations = 350000;
        static  HashAlgorithmName hashAlgorithm = HashAlgorithmName.SHA512;
        static void Main(string[] args)
        {
            string hash = HashPassword("letmein", out byte[] salt);

            Console.WriteLine($"Password hash: {hash}");
            Console.WriteLine($"Generated salt: {Convert.ToHexString(salt)}");
            bool isPasswordValid = VerifyPassword("letmein", hash, salt);
            Console.WriteLine(isPasswordValid);
        }
        static string HashPassword(string password, out byte[] salt)
        {
            salt = RandomNumberGenerator.GetBytes(KeySize);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password,salt,iterations,hashAlgorithm,KeySize);
            return Convert.ToHexString(hash);
        }
        static bool VerifyPassword(string password, string hash, byte[] salt)
        {
            byte[] hashToCompare = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, hashAlgorithm, KeySize);

            return CryptographicOperations.FixedTimeEquals(hashToCompare, Convert.FromHexString(hash));
        }
    }
}
