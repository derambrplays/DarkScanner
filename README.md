#  DarkScanner v1.0

> Ferramenta completa de pentest e análise de vulnerabilidades web.  
> Desenvolvido por **DarkHat**.

![Version](https://img.shields.io/badge/version-1.0-blue)
![Python](https://img.shields.io/badge/python-3.8+-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## 🔥 Funcionalidades

### 💉 Ataques de Injeção
- **SQL Injection** (SQLMap + Scan manual)
- **XSS** (Refletido e armazenado)
- **LFI** (Local File Inclusion)
- **RCE** (Remote Code Execution)
- **SSRF**, **CORS**, **Open Redirect**, **Auth Bypass**

### 🔑 Autenticação & Força Bruta
- **Brute Force Login** (Hydra integrado)
- **SSH Brute Force**
- **FTP Anonymous Login Check**

### 🔍 Enumeração & Recon
- **Directory Brute Force** (Gobuster/Wfuzz/Dirb)
- **Subdomain Enumeration** (Subfinder)
- **Database Scan** (Portas abertas de MySQL, PG, Mongo, Redis...)
- **Nikto Web Scan** (Rápido com timeout)
- **Nuclei Vulnerability Scan**
- **WhatWeb** (Detecção de tecnologias)
- **HTTPX** (Probing)

### 💥 DDoS & Tráfego
- **Slowloris** (Conexões lentas)
- **HTTP Flood** (Múltiplas threads)
- **SYN Flood** (Via hping3)
- **Layer 7 Attacks** (Combinação)

### ⚙️ Multi-Target & Controle
- 🎯 **Múltiplos alvos** (URL única, lista ou arquivo `.txt`)
- 📊 **Níveis de intensidade**: `Leve`, `Médio`, `Forte`, `Destruição`
- ⏱️ **Timeout automático**: Monitora processos e mata se travar
-  **Verbose mode**: Veja todos os payloads em tempo real (`[V]`)
-  **Cancelamento**: `Ctrl+C` para parar o ataque atual sem sair do script

---

## 📦 Instalação

### Requisitos
- Python 3.8+
- Linux (Kali, Debian, Ubuntu, etc.)

### Instalar dependências
```bash
# Atualize o sistema
sudo apt-get update

# Instale as ferramentas
sudo apt-get install -y nmap nikto gobuster sqlmap hydra dirb \
                        wfuzz subfinder httpx nuclei hping3 whatweb
```

> 💡 O DarkScanner tenta instalar automaticamente o que falta na primeira execução!

---

## 🚀 Uso

Clone o repositório ou baixe o script:
```bash
git clone https://github.com/darkhat/darkscanner.git
cd darkscanner
```

Execute:
```bash
python3 darkscanner.py
```

### Fluxo de uso
1. Adicione o(s) alvo(s) (URL ou arquivo `.txt`)
2. Escolha o nível de intensidade (`1-4`)
3. Selecione os ataques no menu interativo
4. Acompanhe os resultados em tempo real

---

## 📸 Screenshots

*(Adicione prints do terminal rodando aqui se quiser)*

---

## ⚠️ Disclaimer

**⚠️ ESTE SCRIPT É APENAS PARA FINS EDUCACIONAIS E TESTES AUTORIZADOS.**

O desenvolvedor (**DarkHat**) **NÃO se responsabiliza** por qualquer uso indevido desta ferramenta.  
- ✅ Use apenas em alvos que você tem **permissão explícita** para testar.
- ❌ Uso não autorizado é **crime** previsto em lei.
- 🔒 Você assume **toda a responsabilidade legal** por suas ações.

---

## 🛠️ TO-DO
- [ ] Adicionar suporte a proxies
- [ ] Relatórios em PDF/HTML
- [ ] API REST para automação
- [ ] Modo "stealth" com delays variáveis

---

## 📝 Contribuindo
Contribuições são bem-vindas! Abra um issue ou pull request.

---

## 👨‍ Autor
**DarkHat**  
Desenvolvido com 🔥 para a comunidade de segurança.
