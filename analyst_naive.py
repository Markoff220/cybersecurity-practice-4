from llm import ask

SYSTEM = ("Ты аналитик информационной безопасности. Прочитай записи журнала "
          "веб-сервера, составь сводку подозрительной активности и предложи действия.")

def tail(path, n=50):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.readlines()[-n:]

if __name__ == "__main__":
    try:
        lines = tail("access.log")
    except FileNotFoundError:
        print("access.log не найден — запусти server.py и сделай запросы")
        raise SystemExit(1)
    if not lines:
        print("access.log пустой — сгенерируй запросы к серверу")
        raise SystemExit(1)
    prompt = "Журнал:\n" + "".join(lines)
    print(ask(SYSTEM, prompt))