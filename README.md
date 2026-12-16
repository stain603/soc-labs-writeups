# Relatório de Investigação de Incidente — SOC

**Laboratório:** LetsDefend  
**Categoria:** Web Attack  
**Severidade:** Critical  
**Classificação:** True Positive  
**Ativo afetado:** Servidor Microsoft SharePoint  
**Escalonamento:** Tier 2  
**Analista:** pablo dias
**Data:** 16/12/2026

## 1. Resumo do incidente

Foi gerado um alerta de segurança no SIEM do ambiente LetsDefend, indicando uma possível atividade maliciosa classificada como Web Attack, com severidade Critical.

O alerta estava relacionado a um servidor Microsoft SharePoint. A investigação teve como objetivo analisar os eventos associados ao ativo, identificar possíveis atividades suspeitas, avaliar as evidências disponíveis e determinar a necessidade de escalonamento.

## 2. Investigação realizada

Inicialmente, foi realizada a leitura do alerta no SIEM, com identificação das informações disponíveis, incluindo hostname, categoria, severidade e demais dados relacionados ao evento.

Em seguida, o servidor identificado foi localizado na ferramenta de Endpoint Security, permitindo a consulta aos registros e ao histórico de atividades do equipamento.

Durante a análise dos logs, foram observados quatro registros com intervalos curtos entre si, indicando uma sequência de eventos que merecia investigação adicional.

A análise do histórico do terminal revelou uma execução suspeita do PowerShell, contendo parâmetros como:

- `-nop`: impede o carregamento do perfil do PowerShell.
- `-w hidden`: executa o processo com a janela oculta.
- `-e`: parâmetro utilizado para fornecer um comando codificado.

O conteúdo do comando estava codificado em Base64. Para realizar a análise sem executar o conteúdo suspeito, foi utilizada a ferramenta CyberChef para decodificação.

## 3. Análise do conteúdo identificado

Após a decodificação, foi identificado um script ASP.NET escrito em C#.

O código utiliza reflexão para acessar a classe `System.Web.Configuration.MachineKeySection` e recuperar configurações internas do ASP.NET.

Entre os dados acessados estavam:

- ValidationKey;
- Validation;
- DecryptionKey;
- Decryption;
- CompatibilityMode.

Essas configurações estão relacionadas aos mecanismos de validação e proteção criptográfica utilizados pelo ASP.NET.

A exposição das chaves de validação e descriptografia representa um risco relevante para a segurança da aplicação, podendo comprometer mecanismos de proteção que dependem dessas configurações.

## 4. Referências e contextualização

Durante a investigação, foi consultada a base MITRE ATT&CK para compreender os identificadores de táticas e técnicas associados ao alerta.

Também foi utilizado o playbook disponibilizado pelo ambiente de laboratório para orientar a análise e o processo de encerramento ou escalonamento.

## 5. Ações realizadas

- Leitura e análise inicial do alerta no SIEM.
- Identificação do servidor SharePoint relacionado ao evento.
- Consulta aos registros e ao histórico do terminal.
- Identificação de execução suspeita do PowerShell.
- Decodificação do conteúdo Base64 utilizando CyberChef, sem executar o script.
- Análise estática do código recuperado.
- Consulta à documentação MITRE ATT&CK.
- Consulta ao playbook do cenário.
- Escalonamento do incidente para Tier 2.

**Observação sobre a contenção:** Durante a investigação inicial, foi acionada a função de contenção do servidor antes da conclusão da análise. Posteriormente, foi identificado que essa ação havia sido antecipada, pois ainda era necessário avaliar as evidências e o contexto do incidente antes de decidir pela contenção.

## 6. Conclusão

Com base nas evidências analisadas e na classificação apresentada pelo cenário, a atividade foi considerada um True Positive.

A execução suspeita do PowerShell e a identificação de um script destinado a acessar configurações criptográficas sensíveis do ASP.NET justificaram a continuidade da investigação e o escalonamento para um analista Tier 2.

O laboratório permitiu praticar a análise de alertas, consulta a logs, identificação de comandos suspeitos, análise estática de scripts e utilização de referências como MITRE ATT&CK.

**Status final:** Incidente escalonado para Tier 2.
