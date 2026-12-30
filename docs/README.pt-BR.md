# Documentação em português

O Cyphra OPAQUE.Net adiciona login por senha a aplicações .NET sem que o servidor receba a senha, nem mesmo no cadastro. Ele implementa o OPAQUE: o cliente prova que sabe a senha, e os dois lados terminam com a mesma chave de sessão.

As páginas detalhadas estão em inglês, assim como os nomes de tipos e métodos. Para uma introdução completa em português, leia o [README](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/README.pt-BR.md).

> [!IMPORTANT]
> O `OpaqueClient` roda onde o usuário digita a senha e precisa de uma biblioteca nativa. Navegadores, Android, iOS e Alpine não são suportados. Veja as [plataformas suportadas](guide/platforms.md).

## Por onde começar

| Quero | Leia |
| --- | --- |
| Ver funcionando em cinco minutos | [Início rápido](guide/quick-start.md) |
| Entender o protocolo | [Como o OPAQUE funciona](guide/concepts.md) |
| Adicionar à minha aplicação | [Registro e login](guide/usage.md), depois [ASP.NET Core](guide/aspnet-core.md) |
| Pedir a um agente de IA que integre | [Guia para agentes de IA](../llm.md) |
| Ajustar o Argon2id | [Configuração do Argon2id](guide/argon2id.md) |
| Tratar erros | [Erros e solução de problemas](guide/errors.md) |
| Consultar um método | [Referência da API](reference/api.md) |
| Ir para produção | [Uso seguro e limites conhecidos](security/secure-use.md) |
| Atualizar da 1.x | [Notas de migração](../CHANGELOG.md#migrating-from-1x) |

## Projeto

| Quero | Leia |
| --- | --- |
| Contribuir | [Como contribuir](../CONTRIBUTING.md) |
| Entender como .NET e Rust se conectam | [Arquitetura](development/architecture.md) |
| Ver quais partes podem passar de Rust para C# | [Migração para C#](development/csharp-migration.md) |
| Compilar, testar ou adicionar uma plataforma | [Build e testes](development/building.md) |
| Publicar uma versão | [Empacotamento e releases](development/releasing.md) |
| Reportar uma vulnerabilidade | [Política de segurança](security/policy.md) |

Este projeto é um fork do [Vaultic-LLC/OPAQUE.Net](https://github.com/Vaultic-LLC/OPAQUE.Net) com foco em segurança, sob a licença MIT.
