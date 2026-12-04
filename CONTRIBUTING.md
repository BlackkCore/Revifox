# Contributing

Forks and pull requests are welcome.

## License of contributions

Revifox is licensed under [GPL-3.0-only](LICENSE). By submitting a contribution you offer it under that same license, with the same [additional permission](LICENSE-EXCEPTION.txt), and you confirm that you have the right to do so. You keep the copyright in your work. There is nothing else to sign.

Keep existing copyright and license notices. If you add or update a dependency, add its license text to [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) and make sure its license is compatible with GPL-3.0-only.

## Before you open a pull request

```powershell
dotnet build Revifox.sln -warnaserror
```

```powershell
dotnet test Revifox.sln --filter "Category!=DevPc"
```

Never run a system-changing test on your own Windows: use a disposable environment such as Windows Sandbox.

## Names and logos

Forks are welcome to credit Revifox. See the [brand policy](BRAND-POLICY.md) for how to do that without implying that BlackCore endorses your version.
