using System;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DC.Compute;

public sealed class MyParallelPowSolver : IPowSolver
{
    public const int TaskCount = 100;
    public const int MaximumDifficultyBits = 24;
    public const int MaximumWorkers = TaskCount;

    public Task<PowResult> SolveAsync(string seed, int difficultyBits, int workerCount,
        IProgress<PowProgress>? progress, CancellationToken cancellationToken, PowTelemetry? telemetry = null)
    {
        // Валидация параметров (как в базовом классе)
        if (seed is null || seed.Length != 6 || seed.Any(c => c is < '0' or > '9'))
            throw new ArgumentException("The seed must contain exactly six decimal digits (0–9).", nameof(seed));
        if (difficultyBits is < 1 or > MaximumDifficultyBits)
            throw new ArgumentOutOfRangeException(nameof(difficultyBits), "Difficulty must be between 1 and 24 bits.");
        if (workerCount is < 1 or > MaximumWorkers)
            throw new ArgumentOutOfRangeException(nameof(workerCount), "Worker count must be between 1 and 100.");

        return Task.Run(() =>
        {
            var stopwatch = Stopwatch.StartNew();
            telemetry?.Start();

            // Потокобезопасные структуры для сбора результатов
            var solutions = new PowSolution?[TaskCount];
            long totalAttempts = 0;
            int completed = 0;

            // Очередь задач (Work-stealing). Каждый воркер берет следующую задачу.
            var taskQueue = new ConcurrentQueue<int>(Enumerable.Range(0, TaskCount));

            try
            {
                // Запускаем N воркеров
                Parallel.For(0, workerCount, new ParallelOptions { CancellationToken = cancellationToken }, _ =>
                {
                    // Каждый воркер имеет свой буфер для хеширования
                    Span<byte> hash = stackalloc byte[32];
                    int taskId;

                    // Пока в очереди есть задачи — берем следующую
                    while (taskQueue.TryDequeue(out taskId))
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        int lane = telemetry?.BeginWork(taskId) ?? -1;
                        long taskAttempts = 0;

                        try
                        {
                            // Сообщаем о старте задачи
                            progress?.Report(new PowProgress(taskId, null, Volatile.Read(ref completed), Interlocked.Read(ref totalAttempts)));

                            // Решаем задачу
                            ulong nonce = SolveChallenge(seed, taskId, difficultyBits, cancellationToken, telemetry, lane, ref taskAttempts);

                            cancellationToken.ThrowIfCancellationRequested();

                            var solution = new PowSolution(taskId, nonce);
                            solutions[taskId] = solution;

                            long recordedAttempts = Interlocked.Add(ref totalAttempts, taskAttempts);
                            int recordedCompleted = Interlocked.Increment(ref completed);

                            telemetry?.Solved(taskId);
                            progress?.Report(new PowProgress(taskId, solution, recordedCompleted, recordedAttempts));
                        }
                        finally
                        {
                            telemetry?.EndWork(lane);
                        }
                    }
                });

                stopwatch.Stop();
                cancellationToken.ThrowIfCancellationRequested();

                // Собираем результаты (фильтруем null, если что-то пошло не так)
                var finalSolutions = solutions.Where(s => s != null).Cast<PowSolution>().ToList();

                return new PowResult(finalSolutions, stopwatch.Elapsed, completed, workerCount, totalAttempts);
            }
            finally
            {
                telemetry?.Finish();
            }
        }, cancellationToken);
    }

    private static ulong SolveChallenge(string seed, int taskId, int difficultyBits,
        CancellationToken cancellationToken, PowTelemetry? telemetry, int lane, ref long taskAttempts)
    {
        // Префикс задачи, который не меняется
        byte[] prefix = Encoding.UTF8.GetBytes(FormattableString.Invariant($"BSU-POW-1|{seed}|{taskId}|"));

        // Буфер для сообщения (префикс + до 20 цифр для ulong)
        Span<byte> message = stackalloc byte[prefix.Length + 20];
        prefix.AsSpan().CopyTo(message);

        Span<byte> hash = stackalloc byte[32];
        long reported = 0;

        for (ulong nonce = 0; ; nonce++)
        {
            // Проверка отмены раз в 256 итераций
            if ((nonce & 255UL) == 0) cancellationToken.ThrowIfCancellationRequested();

            // Форматируем nonce в конец буфера
            if (!Utf8Formatter.TryFormat(nonce, message[prefix.Length..], out int digits))
                throw new InvalidOperationException("Could not encode the nonce.");

            // Считаем хеш
            SHA256.HashData(message[..(prefix.Length + digits)], hash);
            taskAttempts++;

            // Обновляем телеметрию порциями (раз в 8192 попытки), чтобы не тормозить
            if (telemetry != null && (taskAttempts & 8191) == 0)
            {
                telemetry.AddAttempts(lane, taskId, taskAttempts - reported);
                reported = taskAttempts;
            }

            // Проверяем, подходит ли хеш
            if (HasLeadingZeroBits(hash, difficultyBits))
            {
                telemetry?.AddAttempts(lane, taskId, taskAttempts - reported);
                return nonce;
            }

            if (nonce == ulong.MaxValue)
                throw new InvalidOperationException($"Task {taskId} exhausted all unsigned 64-bit nonces.");
        }
    }

    private static bool HasLeadingZeroBits(ReadOnlySpan<byte> hash, int difficultyBits)
    {
        int completeBytes = difficultyBits / 8;
        for (int index = 0; index < completeBytes; index++)
            if (hash[index] != 0) return false;
        int remainingBits = difficultyBits % 8;
        return remainingBits == 0 || (hash[completeBytes] >> (8 - remainingBits)) == 0;
    }
}