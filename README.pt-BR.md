# Cyphra OPAQUE.Net

**Login por senha para .NET em que o servidor nunca vê a senha.**

[![NuGet](https://img.shields.io/nuget/v/Cyphra.OPAQUE.Net?logo=nuget&label=NuGet)](https://www.nuget.org/packages/Cyphra.OPAQUE.Net)
[![Downloads](https://img.shields.io/nuget/dt/Cyphra.OPAQUE.Net?label=downloads)](https://www.nuget.org/packages/Cyphra.OPAQUE.Net)
[![.NET 8 | 10 | 11](https://img.shields.io/badge/.NET-8%20%7C%2010%20%7C%2011-512BD4?logo=dotnet)](docs/guide/platforms.md)
[![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green)](LICENSE)

[Site](https://samueltorres-io.github.io/cyphra.OPAQUE.Net/) · [Documentação](docs/README.pt-BR.md) · [Referência da API](docs/reference/api.md) · [Uso seguro](docs/security/secure-use.md) · [Guia para agentes de IA](llm.md) · [English](README.md)

![Como o OPAQUE funciona: o cliente cega a senha localmente, cliente e servidor trocam um token cego, uma resposta OPRF e uma troca de chaves, e os dois terminam com a mesma chave de sessão. O servidor não armazena a senha.](site/img.jpeg)

O Cyphra OPAQUE.Net implementa o OPAQUE, uma troca de chaves autenticada por senha: o cliente prova que conhece a senha sem enviá-la, e os dois lados terminam com a mesma chave de sessão. É uma API .NET sobre uma biblioteca nativa em Rust baseada no [opaque-ke](https://github.com/facebook/opaque-ke).

## Por que OPAQUE

| | Hash da senha no servidor (bcrypt, Argon2) | OPAQUE |
| --- | --- | --- |
| O servidor recebe a senha | Em todo login | Nunca, nem no cadastro |
| A senha pode vazar por logs ou memória do servidor | Sim | Não |
| Banco de dados roubado | O ataque offline pode começar na hora | O ataque offline também precisa do `serverSetup` e não pode ser pré-computado |
| Resultado do login | Sim ou não | Sim ou não, mais uma chave de sessão comum aos dois lados |

O OPAQUE não torna fortes as senhas fracas e não substitui TLS nem limite de tentativas.

## Como funciona o login

```text
  CLIENTE  tem a senha                      SERVIDOR  tem o serverSetup e o registro

  StartLogin(senha)
        ------------- StartLoginRequest ------------->  StartSealedLogin
                                                        guarda o SealedLoginState
        <-------------- LoginResponse ----------------
  FinishLogin(senha)
        ------------- FinishLoginRequest ------------>  FinishSealedLogin

  SessionKey                        ==                  serverSessionKey
```

## Início rápido

```sh
dotnet add package Cyphra.OPAQUE.Net
```

Este programa cadastra um usuário e faz login. Os dois lados rodam no mesmo processo só para encurtar o exemplo: numa aplicação real, o `OpaqueClient` roda no dispositivo do usuário e o `OpaqueServer`, no seu servidor.

```csharp
using OPAQUE.Net;

var client = new OpaqueClient();
var server = new OpaqueServer();
var replayCache = new LoginStateReplayCache(); // um por processo

const string user = "usuario-123";
const string password = "senha forte do usuário";

// Uma vez por implantação. É um segredo de longo prazo: guarde num cofre de segredos.
server.CreateSetup(out var serverSetup);

// Cadastro, uma vez por usuário
client.StartRegistration(password, out var regStart);
server.CreateRegistrationResponse(serverSetup!, user, regStart!.RegistrationRequest, out var regResponse);
client.FinishRegistration(password, regResponse!, regStart.ClientRegistrationState, out var regFinish);
string record = regFinish!.RegistrationRecord; // o servidor guarda isto junto da conta

// Login, toda vez
client.StartLogin(password, out var loginStart);
server.StartSealedLogin(serverSetup!, loginStart!.StartLoginRequest, user, record, out var serverStart, out _);

if (!client.FinishLogin(loginStart.ClientLoginState, serverStart!.LoginResponse, password, out var loginFinish))
    throw new Exception("Credenciais inválidas.");

if (!server.FinishSealedLogin(serverSetup!, user, serverStart.SealedLoginState,
        loginFinish!.FinishLoginRequest, replayCache.TryConsume, out var serverSessionKey))
    throw new Exception("Falha no login.");

Console.WriteLine(loginFinish.SessionKey == serverSessionKey); // True
```

Todo método retorna `false` em caso de falha, então verifique cada um em produção. O [guia de uso](docs/guide/usage.md) mostra a versão com as verificações, e o [llm.md](llm.md) traz um servidor ASP.NET Core e um cliente completos (ambos em inglês).

## Plataformas suportadas

| | x64 | arm64 |
| --- | :---: | :---: |
| Linux (glibc 2.17 ou mais nova) | ✅ | ✅ |
| Windows | ✅ | ✅ |
| macOS | ✅ | ✅ |

O cliente também precisa da biblioteca nativa, então **navegadores (WebAssembly), Android, iOS e Alpine/musl não são suportados**. Compilar para um runtime sem suporte emite o aviso `OPAQUE001`. Veja [plataformas suportadas](docs/guide/platforms.md).

## Antes de colocar em produção

- Proteja o `serverSetup`. Perdê-lo invalida todos os registros de cadastro.
- Rode o `OpaqueClient` onde o usuário digita a senha. Enviar a senha ao servidor para rodá-lo lá anula o protocolo.
- Use TLS e limite as tentativas de login por conta e por origem.
- Responda com o mesmo erro para qualquer falha e nunca registre em log senhas, registros, estados ou chaves.

A lista completa está em [uso seguro e limites conhecidos](docs/security/secure-use.md). Esta biblioteca não substitui um modelo de ameaças nem uma revisão de segurança da sua aplicação.

## Verificar uma versão

Todo pacote tem procedência de build assinada. Baixe o `.nupkg` do [release no GitHub](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/releases) (o NuGet.org acrescenta a própria assinatura, o que altera o arquivo) e rode:

```sh
gh attestation verify Cyphra.OPAQUE.Net.<versão>.nupkg -R samueltorres-io/cyphra.OPAQUE.Net
```

## Referências

- **Artigo:** S. Jarecki, H. Krawczyk e J. Xu, [*OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-Computation Attacks*](https://eprint.iacr.org/2018/163), 2018.
- **Especificação:** [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807), julho de 2025.
- **O que esta biblioteca implementa:** draft-irtf-cfrg-opaque-16, por meio do opaque-ke 3.0. Não há garantia de que registros e mensagens interoperem com a RFC 9807 nem com outros drafts.

Este é um fork mantido e focado em segurança do [Vaultic-LLC/OPAQUE.Net](https://github.com/Vaultic-LLC/OPAQUE.Net).

## Contribuição

Leia o [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um pull request. Reporte vulnerabilidades de forma privada, conforme a [política de segurança](docs/security/policy.md).

Distribuído sob a [licença MIT](LICENSE).
